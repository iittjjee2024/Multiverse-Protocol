"""
Live traffic simulator.

Benign traffic and attack traffic are *replayed from real NSL-KDD records* (held-out split that the
classifier never trained on) and mapped onto the simulated enterprise network. Kill-chain stages
that NSL-KDD does not label (C2 beaconing, data exfiltration) are synthesised on top of real benign
records by changing timing / volume, and are caught by the behavioural rules.
"""
from __future__ import annotations

import itertools
import random
from dataclasses import dataclass, field
from pathlib import Path

import joblib

from .network import DEVICE_BY_ID, PUBLIC_WEB, SERVICE_TO_HOST, WORKSTATIONS

POOL_PATH = Path(__file__).resolve().parents[2] / "models" / "replay_pool.joblib"

PROBE = ["portsweep", "nmap", "satan", "ipsweep", "mscan", "saint"]
DOS = ["neptune", "smurf", "apache2", "back", "processtable", "pod", "teardrop"]
BRUTE = ["guess_passwd"]
R2L = ["guess_passwd", "warezmaster", "snmpguess", "multihop"]
U2R = ["buffer_overflow", "rootkit", "perl", "loadmodule", "ps", "xterm", "httptunnel"]

_flow_ids = itertools.count(1)


def rand_ext_ip(rng: random.Random, prefixes=(45, 77, 89, 91, 103, 185, 193, 194, 212)) -> str:
    return f"{rng.choice(prefixes)}.{rng.randint(1, 254)}.{rng.randint(0, 254)}.{rng.randint(1, 254)}"


@dataclass
class Phase:
    name: str
    stage: str                    # kill-chain stage (for narration)
    kind: str                     # replay | c2 | exfil
    labels: list[str]
    src: str                      # 'attacker' | 'botnet' | 'foothold' | host id
    dst: list[str]
    rate: float                   # flows per tick
    duration: int
    compromise: str | None = None  # host id or 'next_target'
    level: int = 1                # 1 = user, 2 = root
    narrative: str = ""


@dataclass
class Scenario:
    key: str
    name: str
    phases: list[Phase]
    attacker_ip: str
    c2_ip: str | None = None
    botnet: list[str] = field(default_factory=list)
    rotates: bool = False
    idx: int = 0
    tick_in_phase: int = 0
    attempted: int = 0
    delivered: int = 0
    status: str = "running"       # running | neutralized | completed
    lateral_queue: list[str] = field(default_factory=list)

    @property
    def phase(self) -> Phase | None:
        return self.phases[self.idx] if self.idx < len(self.phases) else None


class TrafficSimulator:
    def __init__(self, seed: int = 1337):
        self.rng = random.Random(seed)
        self.pool = joblib.load(POOL_PATH)
        self.normal = self.pool["normal"].to_dict("records")
        self.records = {k: v.to_dict("records") for k, v in self.pool.items()}
        self.customers = [rand_ext_ip(self.rng, (49, 59, 103, 106, 117, 122, 157, 182)) for _ in range(80)]
        self.reset()

    # ------------------------------------------------------------------ state
    def reset(self):
        self.t = 0
        self.scenarios: list[Scenario] = []
        self.truth_compromised: dict[str, int] = {}   # host -> 1 user, 2 root
        self.encrypted: set[str] = set()
        self.dos_load: dict[str, float] = {}
        self.beacon_due: dict[str, int] = {}
        self.events: list[dict] = []

    def _event(self, text: str, kind: str = "attack"):
        self.events.append({"t": self.t, "text": text, "kind": kind})

    # -------------------------------------------------------------- scenarios
    def start(self, key: str) -> Scenario:
        rng = self.rng
        atk = rand_ext_ip(rng)
        if key == "recon":
            sc = Scenario(key, "Port Scan / Reconnaissance", [
                Phase("Network service discovery", "Reconnaissance", "replay", PROBE, "attacker",
                      ["web-01", "mail-01", "dns-01"], 7, 22,
                      narrative="External actor sweeping DMZ ports and services")], atk)
        elif key == "ddos":
            bots = [rand_ext_ip(rng) for _ in range(14)]
            sc = Scenario(key, "DDoS Flood on Web Portal", [
                Phase("SYN / ICMP / HTTP flood", "Impact", "replay", DOS, "botnet", ["web-01"], 34, 35,
                      narrative="Botnet saturating the customer web portal")], atk, botnet=bots)
        elif key == "bruteforce":
            sc = Scenario(key, "Credential Brute Force", [
                Phase("Password guessing on mail services", "Initial Access", "replay", BRUTE,
                      "attacker", ["mail-01"], 8, 20, compromise="mail-01", level=1,
                      narrative="Password spraying POP3/Telnet on the mail server")], atk)
        elif key == "doomsday":
            c2 = rand_ext_ip(rng, (5, 37, 92, 179))
            sc = Scenario(key, "DOOMSDAY APT (full kill chain)", [
                Phase("Recon of perimeter", "Reconnaissance", "replay", PROBE, "attacker",
                      ["web-01", "mail-01", "dns-01", "ws-06"], 5, 8,
                      narrative="APT group maps the perimeter"),
                Phase("RDP/FTP credential attack on IT admin", "Initial Access", "replay", R2L,
                      "attacker", ["ws-06"], 4, 10, compromise="ws-06", level=1,
                      narrative="Credential attack lands on the IT admin workstation (ws-06)"),
                Phase("Privilege escalation", "Privilege Escalation", "replay", U2R, "attacker",
                      ["ws-06"], 1.5, 7, compromise="ws-06", level=2,
                      narrative="Buffer overflow / rootkit grants SYSTEM on ws-06"),
                Phase("C2 channel established", "Command & Control", "c2", [], "foothold", [], 0, 6,
                      narrative="Implant beacons to C2 server"),
                Phase("Lateral movement to crown jewels", "Lateral Movement", "replay",
                      ["ipsweep", "portsweep", "nmap", "guess_passwd", "warezmaster"], "foothold",
                      ["ad-01", "file-01", "db-01", "ws-04", "backup-01"], 5, 16,
                      compromise="next_target", level=2,
                      narrative="Attacker pivots from ws-06 into the server zone"),
                Phase("Data exfiltration", "Exfiltration", "exfil", [], "foothold", [], 2, 12,
                      narrative="Customer DB and file shares streamed to C2"),
                Phase("Ransomware detonation", "Impact", "impact", [], "foothold", [], 0, 4,
                      narrative="Ransomware encrypts every compromised host"),
            ], atk, c2_ip=c2, rotates=True)
            sc.lateral_queue = ["ad-01", "db-01", "file-01", "backup-01"]
        else:
            raise ValueError(f"unknown scenario {key}")
        self.scenarios.append(sc)
        self._event(f"[{sc.name}] started from {atk}", "scenario")
        return sc

    def stop_all(self):
        for s in self.scenarios:
            if s.status == "running":
                s.status = "stopped"
        self._event("All attack scenarios stopped", "scenario")

    # ------------------------------------------------------------------ flows
    def _flow(self, src, dst, rec, truth, label, stage=None):
        return {"id": next(_flow_ids), "t": self.t, "src": src, "dst": dst, "features": rec,
                "truth": truth, "label": label, "stage": stage}

    def _benign(self, n: int) -> list[dict]:
        out = []
        rng = self.rng
        for _ in range(n):
            rec = dict(rng.choice(self.normal))
            svc = rec["service"]
            host = SERVICE_TO_HOST.get(svc)
            r = rng.random()
            if svc in ("http", "http_443") and r < 0.45:
                src, dst = rng.choice(self.customers), "web-01"
            elif host and r < 0.8:
                src, dst = rng.choice(WORKSTATIONS + ["prn-01"] * 1), host
            else:
                src, dst = rng.choice(WORKSTATIONS), rng.choice(PUBLIC_WEB)
            if rng.random() < 0.04:  # web tier talks to DB / backups
                src, dst = rng.choice([("web-01", "db-01"), ("backup-01", "file-01"),
                                       ("ad-01", "dns-01"), ("cam-01", "hvac-01")])
            out.append(self._flow(src, dst, rec, "normal", "normal"))
        return out

    def _sample(self, labels: list[str]) -> tuple[str, dict]:
        labels = [l for l in labels if l in self.records]
        label = self.rng.choice(labels)
        return label, dict(self.rng.choice(self.records[label]))

    def _foothold(self, sc: Scenario, blocked: callable) -> str | None:
        hosts = [h for h, lvl in self.truth_compromised.items()
                 if not blocked(h) and h not in self.encrypted]
        if not hosts:
            return None
        hosts.sort(key=lambda h: (-self.truth_compromised[h], h != "ws-06"))
        return hosts[0]

    def tick(self, net) -> tuple[list[dict], list[dict]]:
        """Advance one tick. `net` is the ResponseState (isolation/blocking).
        Returns (delivered_flows, dropped_flows)."""
        self.t += 1
        rng = self.rng
        flows = self._benign(rng.randint(18, 28))
        self.dos_load = {}

        for sc in self.scenarios:
            if sc.status != "running":
                continue
            ph = sc.phase
            if ph is None:
                sc.status = "completed"
                self._event(f"[{sc.name}] completed", "scenario")
                continue
            if ph.src == "foothold" and self._foothold(sc, net.is_isolated) is None:
                sc.status = "neutralized"
                self._event(f"[{sc.name}] NEUTRALIZED - attacker lost every foothold", "defense")
                continue
            if sc.tick_in_phase == 0:
                self._event(f"[{sc.name}] {ph.stage}: {ph.narrative}")
            n = int(ph.rate) + (1 if rng.random() < ph.rate - int(ph.rate) else 0)
            # botnet churn: infected bots come and go, so static IP blocking decays over time
            if sc.botnet and rng.random() < 0.5:
                sc.botnet[rng.randrange(len(sc.botnet))] = rand_ext_ip(rng)

            # rotate attacker IP when blocked (sophisticated actor)
            if sc.rotates and net.is_blocked_ip(sc.attacker_ip) and rng.random() < 0.12 \
                    and ph.src == "attacker":
                old = sc.attacker_ip
                sc.attacker_ip = rand_ext_ip(rng)
                self._event(f"[{sc.name}] attacker rotated infrastructure {old} -> {sc.attacker_ip}")

            if ph.kind == "replay":
                for _ in range(n):
                    if ph.src == "botnet":
                        src = rng.choice(sc.botnet)
                    elif ph.src == "attacker":
                        src = sc.attacker_ip
                    else:
                        src = self._foothold(sc, net.is_isolated)
                        if src is None:
                            continue
                    targets = ph.dst
                    if ph.compromise == "next_target" and sc.lateral_queue:
                        targets = [sc.lateral_queue[0]] * 3 + ph.dst
                    dst = rng.choice(targets)
                    if dst == src:
                        continue
                    label, rec = self._sample(ph.labels)
                    flows.append(self._flow(src, dst, rec, "attack", label, ph.stage))
            elif ph.kind in ("c2", "exfil"):
                pass  # handled by implant behaviour below
            elif ph.kind == "impact" and sc.tick_in_phase == ph.duration - 1:
                victims = [h for h in self.truth_compromised
                           if not net.is_isolated(h) and h not in self.encrypted]
                for h in victims:
                    self.encrypted.add(h)
                if victims:
                    self._event(f"[{sc.name}] RANSOMWARE detonated on {', '.join(victims)}", "impact")

            # exfil traffic during the exfil phase
            if ph.kind == "exfil" and sc.c2_ip:
                srcs = [h for h in self.truth_compromised if DEVICE_BY_ID[h]["data"] >= 7
                        and not net.is_isolated(h)] or \
                       [h for h in self.truth_compromised if not net.is_isolated(h)]
                for h in srcs[:3]:
                    for _ in range(n):
                        rec = dict(rng.choice(self.normal))
                        rec.update(service="http", flag="SF", src_bytes=rng.randint(2_500_000, 9_000_000),
                                   dst_bytes=rng.randint(200, 800), duration=rng.randint(20, 90))
                        flows.append(self._flow(h, sc.c2_ip, rec, "attack", "exfiltration", "Exfiltration"))
            sc.tick_in_phase += 1
            if sc.tick_in_phase >= ph.duration:
                self._finish_phase(sc, ph, net)

        # implant beaconing from every truly compromised host (periodic, low volume)
        for sc in self.scenarios:
            if sc.c2_ip and sc.status in ("running", "completed") and sc.idx >= 3:
                for h in list(self.truth_compromised):
                    due = self.beacon_due.setdefault(h, self.t)
                    if self.t >= due and not net.is_isolated(h):
                        rec = dict(rng.choice(self.normal))
                        rec.update(service="http", flag="SF", src_bytes=rng.randint(180, 320),
                                   dst_bytes=rng.randint(90, 160), duration=0)
                        flows.append(self._flow(h, sc.c2_ip, rec, "attack", "c2_beacon", "Command & Control"))
                        self.beacon_due[h] = self.t + 3

        delivered, dropped = [], []
        for f in flows:
            reason = net.drop_reason(f, rng)
            if reason:
                f["dropped"] = reason
                dropped.append(f)
            else:
                delivered.append(f)
                if f["truth"] == "attack" and f["dst"] in DEVICE_BY_ID and f["stage"] == "Impact":
                    self.dos_load[f["dst"]] = self.dos_load.get(f["dst"], 0) + 1
        # track delivery for the current phase of each scenario
        for sc in self.scenarios:
            if sc.status == "running" and sc.phase:
                att = [f for f in flows if f["truth"] == "attack" and f.get("stage") == sc.phase.stage]
                sc.attempted += len(att)
                sc.delivered += len([f for f in att if not f.get("dropped")])
        return delivered, dropped

    def _finish_phase(self, sc: Scenario, ph: Phase, net):
        if ph.kind == "replay":
            success = sc.attempted > 0 and sc.delivered / sc.attempted > 0.25
        else:
            success = True
        if ph.kind == "replay" and ph.src != "botnet" and not success:
            sc.status = "neutralized"
            self._event(f"[{sc.name}] NEUTRALIZED - '{ph.name}' blocked by defences", "defense")
            return
        if ph.compromise and success:
            if ph.compromise == "next_target":
                for _ in range(3):
                    if not sc.lateral_queue:
                        break
                    h = sc.lateral_queue.pop(0)
                    if not net.is_isolated(h):
                        self.truth_compromised[h] = max(self.truth_compromised.get(h, 0), ph.level)
                        self._event(f"[{sc.name}] {h} compromised via lateral movement")
            else:
                h = ph.compromise
                if net.creds_reset_after(h, self.t - ph.duration) and ph.level == 1:
                    self._event(f"[{sc.name}] credential attack on {h} failed (credentials reset)", "defense")
                    sc.status = "neutralized"
                    return
                if not net.is_isolated(h):
                    self.truth_compromised[h] = max(self.truth_compromised.get(h, 0), ph.level)
                    self._event(f"[{sc.name}] {h} compromised ({'root' if ph.level == 2 else 'user'} access)")
        # foothold phases stall if attacker has no live foothold
        sc.idx += 1
        sc.tick_in_phase = sc.attempted = sc.delivered = 0
        nxt = sc.phase
        if nxt and nxt.src == "foothold" and self._foothold(sc, net.is_isolated) is None:
            sc.status = "neutralized"
            self._event(f"[{sc.name}] NEUTRALIZED - attacker lost every foothold", "defense")

    def evict(self, host: str, reason: str):
        if host in self.truth_compromised:
            del self.truth_compromised[host]
            self._event(f"Attacker evicted from {host} ({reason})", "defense")

    def active(self) -> list[dict]:
        return [{"key": s.key, "name": s.name, "status": s.status,
                 "phase": s.phase.name if s.phase else None,
                 "stage": s.phase.stage if s.phase else None,
                 "progress": round((s.idx + (s.tick_in_phase / s.phase.duration if s.phase else 0))
                                   / len(s.phases), 2)}
                for s in self.scenarios]
