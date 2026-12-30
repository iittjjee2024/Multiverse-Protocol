"""
Hybrid detection engine:
  1. Supervised ML   - RandomForest trained on NSL-KDD classifies each connection (dos/probe/r2l/u2r)
  2. Unsupervised ML - IsolationForest trained on benign traffic flags zero-day anomalies
  3. Behavioural rules over sliding windows (scan fan-out, lateral movement, C2 beaconing, exfil)
  4. Correlation     - alerts are merged into incidents mapped onto the MITRE ATT&CK kill chain
"""
from __future__ import annotations

import itertools
import statistics
from collections import defaultdict, deque
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .network import DEVICE_BY_ID, INFRA, KILL_CHAIN, MITRE, PUBLIC_WEB, is_internal

# Reputation allow-list (major SaaS / CDN ranges) excluded from beacon analysis
ALLOWLIST = set(PUBLIC_WEB)

MODELS = Path(__file__).resolve().parents[2] / "models"

SEVERITY = {"anomaly": 1, "probe": 2, "dos": 3, "r2l": 3, "u2r": 4, "lateral": 4, "c2": 4, "exfil": 4,
            "ransomware": 5}
SEV_NAME = {1: "low", 2: "medium", 3: "high", 4: "critical", 5: "critical"}
CAT_TITLE = {"probe": "Port / Service Scan", "dos": "Denial of Service Flood",
             "r2l": "Remote Access Attack (Brute Force / Exploit)", "u2r": "Privilege Escalation",
             "lateral": "Lateral Movement", "c2": "C2 Beaconing", "exfil": "Data Exfiltration",
             "anomaly": "Behavioural Anomaly", "ransomware": "Ransomware Encryption Activity"}
MITRE["ransomware"] = ("T1486", "Data Encrypted for Impact", "Impact")

_alert_ids = itertools.count(1)
_inc_ids = itertools.count(1)


class Detector:
    def __init__(self):
        clf = joblib.load(MODELS / "classifier.joblib")
        iso = joblib.load(MODELS / "anomaly.joblib")
        self.clf, self.classes, self.features = clf["pipeline"], clf["classes"], clf["features"]
        self.iso, self.iso_thr = iso["pipeline"], iso["threshold"]
        self.reset()

    def reset(self):
        self.t = 0
        self.alerts: dict[int, dict] = {}
        self.open_key: dict[tuple, int] = {}
        self.pending: dict[tuple, list] = defaultdict(list)
        self.incidents: dict[int, dict] = {}
        self.risk: dict[str, float] = defaultdict(float)
        self.compromised: dict[str, str] = {}      # host -> reason
        self.under_attack: dict[str, int] = {}     # host -> last tick
        self.window: deque = deque()               # (t, src, dst, service, src_bytes, external)
        self.beacons: dict[tuple, list] = defaultdict(list)
        self.stats = {"flows": 0, "ml_hits": 0, "rule_hits": 0, "anomaly_hits": 0}
        self.attacker_ips: set[str] = set()

    # --------------------------------------------------------------- ML
    def _score(self, flows: list[dict]):
        X = pd.DataFrame([f["features"] for f in flows])[self.features]
        proba = self.clf.predict_proba(X)
        anom = -self.iso.score_samples(X)
        return proba, anom

    # --------------------------------------------------------------- main
    def process(self, t: int, flows: list[dict], host_events: list[dict]) -> list[dict]:
        self.t = t
        new_alerts: list[dict] = []
        if flows:
            proba, anom = self._score(flows)
            for f, p, a in zip(flows, proba, anom):
                self.stats["flows"] += 1
                k = int(p.argmax())
                cat, conf = self.classes[k], float(p[k])
                p_norm = float(p[self.classes.index("normal")])
                f["ml"] = {"class": cat, "confidence": round(conf, 3), "anomaly": round(float(a), 3)}
                hits = self._flow_rules(f, p_norm)
                if cat != "normal" and conf >= 0.55:
                    self.stats["ml_hits"] += 1
                    hits.append((cat, conf, "ML-RandomForest"))
                elif a > self.iso_thr and p_norm < 0.9:
                    self.stats["anomaly_hits"] += 1
                    hits.append(("anomaly", min(0.99, 0.5 + (a - self.iso_thr)), "ML-IsolationForest"))
                f["detected"] = bool(hits)
                for cat_, conf_, det in hits:
                    al = self._raise(cat_, f["src"], f["dst"], conf_, det, f)
                    if al:
                        new_alerts.append(al)
                self.window.append((t, f["src"], f["dst"], f["features"]["service"],
                                    f["features"]["src_bytes"], f))
        new_alerts += self._window_rules(t)
        for ev in host_events:
            al = self._raise("ransomware", ev["host"], ev["host"], 0.99, "EDR-Telemetry", None,
                             desc=f"Mass file encryption / shadow-copy deletion on {ev['host']}")
            if al:
                new_alerts.append(al)
        # decay
        for h in list(self.risk):
            self.risk[h] *= 0.985
        return new_alerts

    # --------------------------------------------------------------- rules
    def _flow_rules(self, f: dict, p_norm: float) -> list:
        x, hits = f["features"], []
        if x["num_failed_logins"] > 0:
            hits.append(("r2l", 0.9, "Rule-FailedLogin"))
        # admins legitimately get root shells: only alert when the model also finds the session odd
        if (x["root_shell"] > 0 or x["su_attempted"] > 0) and (
                (not is_internal(f["src"]) and p_norm < 0.75) or p_norm < 0.4):
            hits.append(("u2r", 0.95, "Rule-RootShell"))
        if x["serror_rate"] >= 0.9 and x["count"] >= 100:
            hits.append(("dos", 0.92, "Rule-SYNFlood"))
        if is_internal(f["src"]) and not is_internal(f["dst"]) and x["src_bytes"] > 1_000_000:
            hits.append(("exfil", 0.93, "Rule-OutboundVolume"))
        return hits

    def _window_rules(self, t: int) -> list:
        while self.window and self.window[0][0] < t - 10:
            self.window.popleft()
        alerts = []
        fan_hosts, fan_svc, fan_n = defaultdict(set), defaultdict(set), defaultdict(int)
        for (_, src, dst, svc, sb, f) in self.window:
            ml = f.get("ml") or {}
            if is_internal(src) and is_internal(dst) and ml.get("class", "normal") != "normal" \
                    and ml.get("confidence", 0) >= 0.55:
                fan_hosts[src].add(dst)
                fan_n[src] += 1
            if not is_internal(src):
                fan_svc[(src, dst)].add(svc)
            if is_internal(src) and not is_internal(dst) and dst not in ALLOWLIST and sb < 1000 \
                    and f["t"] == t:
                if not self.beacons[(src, dst)] or self.beacons[(src, dst)][-1] != t:
                    self.beacons[(src, dst)].append(t)
        for src, dsts in fan_hosts.items():
            if len(dsts) >= 3 and fan_n[src] >= 5:
                for d in dsts:
                    al = self._raise("lateral", src, d, 0.9, "Rule-InternalFanOut", None,
                                     desc=f"{src} probing/attacking {len(dsts)} internal hosts")
                    if al:
                        alerts.append(al)
        for (src, dst), svcs in fan_svc.items():
            if len(svcs) >= 6 and (src, dst, "dos") not in self.open_key:
                al = self._raise("probe", src, dst, 0.88, "Rule-ServiceFanOut", None,
                                 desc=f"{src} touched {len(svcs)} distinct services on {dst} in 10s")
                if al:
                    alerts.append(al)
        for key, ts in list(self.beacons.items()):
            ts[:] = [x for x in ts if x >= t - 30]
            if len(ts) >= 4:
                gaps = [b - a for a, b in zip(ts[-6:], ts[-5:])]
                if gaps and statistics.pstdev(gaps) <= 0.5 and statistics.mean(gaps) >= 2:
                    al = self._raise("c2", key[0], key[1], 0.9, "Rule-BeaconPeriodicity", None,
                                     desc=f"{key[0]} -> {key[1]} every {statistics.mean(gaps):.1f}s (jitter "
                                          f"{statistics.pstdev(gaps):.2f})")
                    if al:
                        alerts.append(al)
            if not ts:
                del self.beacons[key]
        return alerts

    # --------------------------------------------------------------- alerting
    def _raise(self, cat, src, dst, conf, detector, flow, desc=None):
        t = self.t
        key = (src, dst, cat)
        aid = self.open_key.get(key)
        if aid and t - self.alerts[aid]["last_seen"] <= 8:
            al = self.alerts[aid]
            al["count"] += 1
            al["last_seen"] = t
            al["confidence"] = round(max(al["confidence"], conf), 3)
            if detector not in al["detectors"]:
                al["detectors"].append(detector)
            self._bump(al)
            return None
        # ML-only / anomaly detections must repeat before alerting (noise suppression)
        need = 4 if cat == "anomaly" else (3 if detector.startswith("ML") or detector == "Rule-FailedLogin" else 1)
        if need > 1:
            pend = self.pending[key]
            pend[:] = [x for x in pend if x >= t - 8] + [t]
            if len(pend) < need:
                return None
            del self.pending[key]
        sev = SEVERITY[cat]
        tech = MITRE[cat]
        al = {
            "id": next(_alert_ids), "t": t, "last_seen": t, "category": cat, "title": CAT_TITLE[cat],
            "severity": SEV_NAME[sev], "sev": sev, "src": src, "dst": dst, "confidence": round(conf, 3),
            "detectors": [detector], "count": need, "mitre": tech[0], "technique": tech[1],
            "stage": tech[2],
            "description": desc or self._describe(cat, src, dst, flow),
            "evidence": self._evidence(flow),
        }
        self.alerts[al["id"]] = al
        self.open_key[key] = al["id"]
        if not is_internal(src) and cat != "anomaly":
            self.attacker_ips.add(src)
        self._bump(al)
        al["incident"] = self._correlate(al)
        return al

    def _describe(self, cat, src, dst, flow):
        if flow is None:
            return f"{CAT_TITLE[cat]} from {src} to {dst}"
        x, ml = flow["features"], flow.get("ml", {})
        return (f"{CAT_TITLE[cat]}: {src} -> {dst} ({x['protocol_type']}/{x['service']}, flag {x['flag']}). "
                f"Model: {ml.get('class')} @ {ml.get('confidence', 0):.0%}, anomaly {ml.get('anomaly', 0):.2f}")

    @staticmethod
    def _evidence(flow):
        if flow is None:
            return None
        x = flow["features"]
        keys = ["protocol_type", "service", "flag", "src_bytes", "dst_bytes", "count", "srv_count",
                "serror_rate", "rerror_rate", "num_failed_logins", "root_shell", "dst_host_count"]
        return {k: x[k] for k in keys} | {"ml": flow.get("ml")}

    def _bump(self, al):
        w = {1: 2, 2: 4, 3: 7, 4: 14, 5: 30}[al["sev"]]
        src, dst, cat = al["src"], al["dst"], al["category"]
        if is_internal(dst) and dst not in INFRA:
            self.risk[dst] = min(100, self.risk[dst] + w)
            if cat in ("dos", "probe", "r2l"):
                self.under_attack[dst] = self.t
        if is_internal(src) and src not in INFRA and cat != "anomaly":
            self.risk[src] = min(100, self.risk[src] + w * 1.5)
        # compromise inference
        if cat == "u2r" and is_internal(dst):
            self._mark(dst, "privilege escalation observed")
        if cat == "r2l" and is_internal(dst) and al["count"] >= 100:
            self._mark(dst, "sustained credential attack succeeded (probable)")
        if cat in ("lateral", "c2", "exfil") and is_internal(src):
            self._mark(src, f"originating {CAT_TITLE[cat].lower()}")
        if cat == "ransomware":
            self._mark(src, "ransomware encryption")

    def _mark(self, host, reason):
        if host not in self.compromised:
            self.compromised[host] = reason
            self.risk[host] = max(self.risk[host], 85)

    # --------------------------------------------------------------- incidents
    def _entities(self, al):
        return {e for e in (al["src"], al["dst"]) if e not in INFRA}

    def _correlate(self, al) -> int | None:
        ents = self._entities(al)
        if al["category"] == "anomaly":
            # low-confidence anomalies only attach to an incident that already knows the actor
            for inc in self.incidents.values():
                if inc["status"] != "resolved" and al["src"] in inc["attackers"]:
                    self._attach(inc, al)
                    return inc["id"]
            return None
        match = [i for i in self.incidents.values() if i["status"] != "resolved" and ents & i["entities"]]
        if match:
            inc = match[0]
            for other in match[1:]:  # merge incidents that turn out to be one campaign
                inc["entities"] |= other["entities"]
                inc["attackers"] |= other["attackers"]
                inc["victims"] |= other["victims"]
                inc["alerts"] += other["alerts"]
                inc["stages"] |= other["stages"]
                inc["categories"] |= other["categories"]
                inc["timeline"] += other["timeline"]
                inc["first_seen"] = min(inc["first_seen"], other["first_seen"])
                other["status"] = "resolved"
                other["merged_into"] = inc["id"]
        else:
            inc = {"id": next(_inc_ids), "first_seen": self.t, "status": "open", "entities": set(),
                   "attackers": set(), "victims": set(), "alerts": [], "stages": set(),
                   "categories": set(), "timeline": [], "actions": [], "sev": 0,
                   "contained_at": None, "last_activity": self.t}
            self.incidents[inc["id"]] = inc
        self._attach(inc, al)
        return inc["id"]

    def _attach(self, inc, al):
        inc["entities"] |= self._entities(al)
        if not is_internal(al["src"]):
            inc["attackers"].add(al["src"])
        if is_internal(al["dst"]):
            inc["victims"].add(al["dst"])
        inc["alerts"].append(al["id"])
        inc["stages"].add(al["stage"])
        inc["categories"].add(al["category"])
        inc["sev"] = max(inc["sev"], al["sev"])
        inc["last_activity"] = self.t
        if inc["status"] == "contained" and al["sev"] >= 3:
            inc["status"] = "open"
            inc["timeline"].append({"t": self.t, "text": "Re-opened: new activity after containment"})
        inc["timeline"].append({"t": self.t, "text": f"{al['title']} {al['src']} -> {al['dst']}",
                                "stage": al["stage"], "mitre": al["mitre"]})

    def touch_alert_activity(self, alerts: list[dict]):
        """Keep incident last_activity fresh while aggregated alerts continue."""
        pass

    def incident_view(self, inc) -> dict:
        stages = [s for s in KILL_CHAIN if s in inc["stages"]]
        cats = inc["categories"] - {"anomaly"}
        if len(stages) >= 3:
            title = "Multi-stage APT intrusion"
        elif "ransomware" in cats:
            title = "Ransomware outbreak"
        elif cats == {"dos"}:
            title = "DDoS attack"
        elif cats <= {"probe"}:
            title = "Reconnaissance campaign"
        elif "r2l" in cats and not cats & {"u2r", "lateral", "c2", "exfil"}:
            title = "Credential / remote-access attack"
        else:
            title = " + ".join(sorted(CAT_TITLE[c] for c in cats))
        alerts = [self.alerts[a] for a in inc["alerts"]]
        last = max((a["last_seen"] for a in alerts), default=inc["first_seen"])
        compromised = sorted(h for h in inc["entities"] if h in self.compromised)
        return {
            "id": inc["id"], "title": title, "status": inc["status"], "severity": SEV_NAME[inc["sev"]],
            "sev": inc["sev"], "first_seen": inc["first_seen"], "last_seen": last,
            "attackers": sorted(inc["attackers"]), "victims": sorted(inc["victims"]),
            "compromised": compromised, "stages": stages, "categories": sorted(cats),
            "alert_count": len(alerts), "event_count": sum(a["count"] for a in alerts),
            "timeline": inc["timeline"][-40:], "actions": inc["actions"],
            "mitre": sorted({(a["mitre"], a["technique"]) for a in alerts}),
            "merged_into": inc.get("merged_into"),
        }

    def device_status(self, host, response) -> str:
        if response.is_isolated(host):
            return "isolated"
        if host in self.compromised:
            return "compromised"
        if self.t - self.under_attack.get(host, -99) <= 4:
            return "under_attack"
        if self.risk.get(host, 0) >= 20:
            return "suspicious"
        return "healthy"

    def clear_host(self, host):
        self.compromised.pop(host, None)
        self.risk[host] = 5
