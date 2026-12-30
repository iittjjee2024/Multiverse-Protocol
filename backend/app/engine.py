"""Orchestrates simulator -> detector -> response, and keeps dashboard state."""
from __future__ import annotations

import json
import threading
from collections import deque
from pathlib import Path

from . import multiverse
from .detection import Detector
from .network import DEVICE_BY_ID, DEVICES, HOSTS, INFRA, LINKS, is_internal
from .response import ACTION_INFO, ResponseState
from .simulator import TrafficSimulator

MODELS = Path(__file__).resolve().parents[2] / "models"


class Engine:
    def __init__(self):
        self.lock = threading.RLock()
        self.sim = TrafficSimulator()
        self.det = Detector()
        self.det.clf.named_steps["rf"].n_jobs = 1   # small batches: single thread is faster
        self.metrics = json.loads((MODELS / "metrics.json").read_text())
        self.reset()

    def reset(self):
        with self.lock:
            self.sim.reset()
            self.det.reset()
            self.resp = ResponseState()
            self.auto = False
            self.paused = False
            self.history = deque(maxlen=120)
            self.multiverse: dict[int, dict] = {}
            self.event_cursor = 0
            self.encrypted_seen: set[str] = set()
            self.auto_cooldown: dict[int, int] = {}
            self.totals = {"benign": 0, "malicious": 0, "blocked": 0, "detected": 0, "missed": 0,
                           "false_pos": 0}

    # ---------------------------------------------------------------- tick
    def step(self) -> dict:
        with self.lock:
            delivered, dropped = self.sim.tick(self.resp)
            host_events = [{"host": h} for h in self.sim.encrypted - self.encrypted_seen]
            self.encrypted_seen |= self.sim.encrypted
            new_alerts = self.det.process(self.sim.t, delivered, host_events)
            mal = [f for f in delivered if f["truth"] == "attack"]
            ben = [f for f in delivered if f["truth"] == "normal"]
            det_mal = sum(1 for f in mal if f.get("detected"))
            fp = sum(1 for f in ben if f.get("detected"))
            self.totals["benign"] += len(ben)
            self.totals["malicious"] += len(mal)
            self.totals["blocked"] += len(dropped)
            self.totals["detected"] += det_mal
            self.totals["missed"] += len(mal) - det_mal
            self.totals["false_pos"] += fp
            self.history.append({"t": self.sim.t, "benign": len(ben), "malicious": len(mal),
                                 "detected": det_mal, "blocked": len(dropped)})
            self._update_incident_status()
            auto_actions = self._auto_respond() if self.auto else []
            events = self.sim.events[self.event_cursor:]
            self.event_cursor = len(self.sim.events)
            return {
                "type": "tick", "t": self.sim.t, "kpi": self.kpi(), "devices": self.devices(),
                "externals": self.externals(), "flows": self._flow_sample(delivered, dropped),
                "alerts": [self._alert_light(a) for a in new_alerts],
                "incidents": self.incidents(), "scenarios": self.sim.active(), "events": events,
                "history": list(self.history)[-1], "auto": self.auto, "auto_actions": auto_actions,
                "response": self.resp.snapshot(),
            }

    # ---------------------------------------------------------------- views
    def _alert_light(self, a):
        return {k: a[k] for k in ("id", "t", "title", "severity", "sev", "src", "dst", "confidence",
                                  "detectors", "mitre", "technique", "stage", "description", "category",
                                  "incident", "count")}

    def _node_for(self, addr: str) -> str:
        if addr in DEVICE_BY_ID:
            return addr
        if addr in self.det.attacker_ips or addr in self._c2_ips():
            return addr
        return "internet"

    def _c2_ips(self) -> set[str]:
        return {a["dst"] for a in self.det.alerts.values()
                if a["category"] in ("c2", "exfil") and not is_internal(a["dst"])}

    def _flow_sample(self, delivered, dropped) -> list[dict]:
        out = []
        mal = [f for f in delivered if f.get("detected")]
        ben = [f for f in delivered if not f.get("detected")][:6]
        for f in mal[:30] + ben:
            out.append({"src": self._node_for(f["src"]), "dst": self._node_for(f["dst"]),
                        "mal": bool(f.get("detected")), "cls": (f.get("ml") or {}).get("class")})
        for f in dropped[:10]:
            out.append({"src": self._node_for(f["src"]), "dst": self._node_for(f["dst"]), "dropped": f["dropped"]})
        return out

    def topology(self) -> dict:
        return {"devices": DEVICES, "links": [{"source": a, "target": b} for a, b in LINKS]}

    def devices(self) -> list[dict]:
        return [{"id": h, "status": self.det.device_status(h, self.resp), "risk": round(self.det.risk.get(h, 0)),
                 "encrypted": h in self.sim.encrypted}
                for h in HOSTS]

    def externals(self) -> list[dict]:
        c2 = self._c2_ips()
        ex = [{"id": ip, "role": "attacker", "blocked": ip in self.resp.blocked} for ip in sorted(self.det.attacker_ips)]
        ex += [{"id": ip, "role": "c2", "blocked": ip in self.resp.blocked} for ip in sorted(c2 - self.det.attacker_ips)]
        return ex[-24:]

    def kpi(self) -> dict:
        devs = self.devices()
        inc = [i for i in self.incidents() if i["status"] != "resolved"]
        open_inc = [i for i in inc if i["status"] == "open"]
        level = 5
        top = max([i["sev"] for i in open_inc], default=0)
        comp = sum(1 for d in devs if d["status"] == "compromised")
        if top >= 4 or comp:
            level = 1 if comp >= 3 or any(d["encrypted"] for d in devs) else 2
        elif top == 3:
            level = 3
        elif top >= 1:
            level = 4
        T = self.totals
        return {
            "t": self.sim.t, "flows_total": T["benign"] + T["malicious"], "malicious": T["malicious"],
            "blocked": T["blocked"], "alerts": len(self.det.alerts), "open_incidents": len(open_inc),
            "compromised": comp, "isolated": len(self.resp.isolated), "defcon": level,
            "detection_rate": round(T["detected"] / T["malicious"], 3) if T["malicious"] else None,
            "false_pos_rate": round(T["false_pos"] / T["benign"], 4) if T["benign"] else 0,
            "healthy": sum(1 for d in devs if d["status"] == "healthy"),
        }

    def incidents(self) -> list[dict]:
        out = []
        for inc in self.det.incidents.values():
            if inc.get("merged_into"):
                continue
            v = self.det.incident_view(inc)
            v["has_multiverse"] = inc["id"] in self.multiverse
            out.append(v)
        return sorted(out, key=lambda i: (i["status"] == "resolved", -i["sev"], -i["last_seen"]))

    def _update_incident_status(self):
        t = self.sim.t
        for inc in self.det.incidents.values():
            if inc.get("merged_into") or inc["status"] == "resolved":
                continue
            last = max(self.det.alerts[a]["last_seen"] for a in inc["alerts"])
            live_comp = [h for h in inc["entities"] if h in self.det.compromised and not self.resp.is_isolated(h)]
            if inc["status"] == "open" and t - last >= 12 and not live_comp:
                inc["status"] = "contained"
                inc["contained_at"] = t
                inc["timeline"].append({"t": t, "text": "No hostile activity for 12s - marked contained"})
            elif inc["status"] == "contained" and t - (inc["contained_at"] or t) >= 40:
                inc["status"] = "resolved"

    # ---------------------------------------------------------------- actions
    def act(self, kind: str, target: str, actor="analyst", incident_id=None, note=""):
        with self.lock:
            entry = self.resp.apply(kind, target, self.sim.t, actor=actor, sim=self.sim, note=note)
            if kind == "isolate_host":
                self.sim.evict(target, "host isolated") if self.sim.truth_compromised.get(target) else None
            if kind == "release_host" and target not in self.sim.truth_compromised:
                self.det.clear_host(target)
            if kind == "reset_credentials" and target not in self.sim.truth_compromised:
                if self.det.compromised.get(target, "").startswith("sustained"):
                    self.det.clear_host(target)
            incs = [self.det.incidents[incident_id]] if incident_id in self.det.incidents else [
                i for i in self.det.incidents.values() if target in i["entities"] and i["status"] != "resolved"]
            for inc in incs:
                inc["actions"].append(entry)
                inc["timeline"].append({"t": self.sim.t, "text": f"RESPONSE ({actor}): {entry['label']} {target}"})
            return entry

    def run_multiverse(self, incident_id: int) -> dict:
        with self.lock:
            inc = self.det.incidents.get(incident_id)
            if not inc:
                raise KeyError(incident_id)
            if inc.get("merged_into"):
                inc = self.det.incidents[inc["merged_into"]]
            view = self.det.incident_view(inc)
            result = multiverse.simulate(self.sim, self.resp, self.det, view)
            result["incident_title"] = view["title"]
            self.multiverse[inc["id"]] = result
            return result

    def apply_universe(self, incident_id: int, universe_id: int, actor="analyst") -> list[dict]:
        with self.lock:
            mv = self.multiverse.get(incident_id)
            if not mv:
                raise KeyError(incident_id)
            u = mv["universes"][universe_id]
            entries = []
            for a in u["actions"]:
                try:
                    entries.append(self.act(a["type"], a["target"], actor=actor, incident_id=incident_id,
                                            note=f"Multiverse strategy '{u['name']}'"))
                except ValueError:
                    pass
            mv["applied"] = universe_id
            return entries

    def _auto_respond(self) -> list[dict]:
        done = []
        for v in self.incidents():
            if v["status"] != "open" or v["sev"] < 3:
                continue
            last = self.auto_cooldown.get(v["id"], -99)
            if self.sim.t - last < 10:
                continue
            self.auto_cooldown[v["id"]] = self.sim.t
            mv = self.run_multiverse(v["id"])
            best = mv["universes"][mv["recommended"]]
            if best["actions"]:
                fresh = [a for a in best["actions"] if not self._already(a)]
                if fresh:
                    self.apply_universe(v["id"], mv["recommended"], actor="auto-response")
                    done.append({"incident": v["id"], "strategy": best["name"], "reason": mv["reason"]})
        return done

    def _already(self, a) -> bool:
        k, t = a["type"], a["target"]
        return (k == "isolate_host" and t in self.resp.isolated) or (k == "block_ip" and t in self.resp.blocked) \
            or (k == "rate_limit" and t in self.resp.rate_limited) or \
            (k == "reset_credentials" and self.sim.t - self.resp.cred_resets.get(t, -99) < 30)

    # ---------------------------------------------------------------- detail
    def device_detail(self, dev_id: str) -> dict:
        with self.lock:
            d = dict(DEVICE_BY_ID.get(dev_id) or {"id": dev_id, "name": "External host", "ip": dev_id,
                                                   "type": "external", "zone": "internet"})
            alerts = [self._alert_light(a) for a in self.det.alerts.values() if dev_id in (a["src"], a["dst"])]
            d.update(status=self.det.device_status(dev_id, self.resp) if dev_id in HOSTS else
                     ("blocked" if dev_id in self.resp.blocked else "external"),
                     risk=round(self.det.risk.get(dev_id, 0)), compromise_reason=self.det.compromised.get(dev_id),
                     alerts=sorted(alerts, key=lambda a: -a["t"])[:25],
                     actions=[l for l in self.resp.log if l["target"] == dev_id])
            return d

    def report(self, incident_id: int) -> str:
        with self.lock:
            inc = self.det.incidents[incident_id]
            v = self.det.incident_view(inc)
            alerts = [self.det.alerts[a] for a in inc["alerts"]]
            mv = self.multiverse.get(incident_id)
        L = [f"# Incident Report #{v['id']}: {v['title']}", "",
             f"- **Severity:** {v['severity'].upper()}   **Status:** {v['status']}",
             f"- **First seen:** T+{v['first_seen']}s   **Last seen:** T+{v['last_seen']}s",
             f"- **Attacker infrastructure:** {', '.join(v['attackers']) or 'n/a'}",
             f"- **Victims:** {', '.join(v['victims']) or 'n/a'}",
             f"- **Compromised hosts:** {', '.join(v['compromised']) or 'none'}",
             f"- **Alerts / events:** {v['alert_count']} / {v['event_count']}", "",
             "## Kill chain", " -> ".join(v["stages"]), "", "## MITRE ATT&CK techniques"]
        L += [f"- {m} {n}" for m, n in v["mitre"]]
        L += ["", "## Timeline"] + [f"- T+{e['t']}s  {e['text']}" for e in v["timeline"]]
        L += ["", "## Alerts", "| T | Severity | Alert | Source | Target | Detectors | Conf |",
              "|---|---|---|---|---|---|---|"]
        L += [f"| {a['t']} | {a['severity']} | {a['title']} | {a['src']} | {a['dst']} | "
              f"{', '.join(a['detectors'])} | {a['confidence']:.0%} |" for a in alerts[:60]]
        if mv:
            L += ["", f"## Multiverse analysis (fork at T+{mv['fork_tick']}s, {mv['runs']} futures x "
                      f"{len(mv['universes'])} universes, horizon {mv['horizon']} ticks)",
                  "| Rank | Strategy | Projected loss | Exfil MB | Compromised | Availability | Users hit |",
                  "|---|---|---|---|---|---|---|"]
            for u in sorted(mv["universes"], key=lambda u: u["rank"]):
                m = u["metrics"]
                L.append(f"| {u['rank']} | {u['name']} | ${m['total_loss']:,} | {m['exfil_mb']} | "
                         f"{m['compromised']} | {m['availability']}% | {m['peak_users']} |")
            L += ["", f"**Recommendation:** {mv['reason']}"]
        L += ["", "## Response actions"] + [f"- T+{a['t']}s {a['label']} -> {a['target']} ({a['actor']})"
                                            for a in v["actions"]] or ["- none"]
        return "\n".join(L)

    def action_catalog(self):
        return [{"type": k, "label": v[0], "description": v[1]} for k, v in ACTION_INFO.items()]
