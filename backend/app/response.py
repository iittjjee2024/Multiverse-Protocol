"""Response / containment state: what the defender has done to the network."""
from __future__ import annotations

import copy
import itertools

from .network import DEVICE_BY_ID, INFRA

_act_ids = itertools.count(1)

FLOOD_FLAGS = {"S0", "REJ", "RSTO", "RSTOS0", "SH", "S1", "S2", "S3"}

ACTION_INFO = {
    "isolate_host": ("Isolate host", "Quarantine VLAN: all traffic to/from the host is dropped"),
    "release_host": ("Release host", "Return host to production network"),
    "block_ip": ("Block IP at firewall", "Edge firewall drops all traffic to/from the address"),
    "unblock_ip": ("Unblock IP", "Remove firewall block"),
    "rate_limit": ("DDoS scrubbing", "Rate-limit / scrub flood-like traffic towards the host"),
    "reset_credentials": ("Reset credentials", "Force password reset, revoke tokens, kill sessions"),
}


class ResponseState:
    def __init__(self):
        self.isolated: set[str] = set()
        self.blocked: set[str] = set()
        self.rate_limited: set[str] = set()
        self.cred_resets: dict[str, int] = {}
        self.log: list[dict] = []
        self._rl_tick, self._rl_counts = -1, {}

    def fork(self) -> "ResponseState":
        r = ResponseState()
        r.isolated, r.blocked = set(self.isolated), set(self.blocked)
        r.rate_limited, r.cred_resets = set(self.rate_limited), dict(self.cred_resets)
        return r

    # ---------------------------------------------------------------- queries
    def is_isolated(self, h: str) -> bool:
        return h in self.isolated

    def is_blocked_ip(self, ip: str) -> bool:
        return ip in self.blocked

    def creds_reset_after(self, h: str, t: int) -> bool:
        return self.cred_resets.get(h, -1) >= t

    def drop_reason(self, f: dict, rng) -> str | None:
        src, dst = f["src"], f["dst"]
        if src in self.isolated or dst in self.isolated:
            return "isolated"
        if src in self.blocked or dst in self.blocked:
            return "firewall"
        if dst in self.rate_limited and src not in DEVICE_BY_ID:
            x = f["features"]
            floody = x["flag"] in FLOOD_FLAGS or x["count"] >= 60 or x["service"] in ("ecr_i", "eco_i") \
                or x["serror_rate"] > 0.5
            if (floody and rng.random() < 0.93) or (not floody and rng.random() < 0.03):
                return "scrubbed"
            # per-source token bucket: at most 1 connection per source per tick
            key = (f["t"], src, dst)
            if self._rl_tick != f["t"]:
                self._rl_tick, self._rl_counts = f["t"], {}
            self._rl_counts[key] = self._rl_counts.get(key, 0) + 1
            if self._rl_counts[key] > 1:
                return "scrubbed"
        return None

    # ---------------------------------------------------------------- actions
    def apply(self, kind: str, target: str, t: int, actor: str = "analyst", sim=None, note: str = "") -> dict:
        if kind == "isolate_host":
            if target in INFRA or target not in DEVICE_BY_ID:
                raise ValueError("cannot isolate infrastructure / unknown device")
            self.isolated.add(target)
        elif kind == "release_host":
            self.isolated.discard(target)
        elif kind == "block_ip":
            if target in DEVICE_BY_ID:
                raise ValueError("block_ip expects an external IP; use isolate_host for internal devices")
            self.blocked.add(target)
        elif kind == "unblock_ip":
            self.blocked.discard(target)
        elif kind == "rate_limit":
            self.rate_limited.add(target)
        elif kind == "reset_credentials":
            self.cred_resets[target] = t
            if sim is not None and sim.truth_compromised.get(target) == 1:
                sim.evict(target, "credentials reset, sessions killed")
        else:
            raise ValueError(f"unknown action {kind}")
        entry = {"id": next(_act_ids), "t": t, "action": kind, "label": ACTION_INFO[kind][0],
                 "target": target, "actor": actor, "note": note}
        self.log.append(entry)
        return entry

    def snapshot(self) -> dict:
        return {"isolated": sorted(self.isolated), "blocked": sorted(self.blocked),
                "rate_limited": sorted(self.rate_limited), "cred_resets": self.cred_resets,
                "log": self.log[-50:]}


def clone_sim(sim, seed: int):
    """Fork the live simulator into an independent parallel universe (shares the read-only data pool)."""
    import random
    u = copy.copy(sim)
    u.rng = random.Random(seed)
    u.scenarios = copy.deepcopy(sim.scenarios)
    u.truth_compromised = dict(sim.truth_compromised)
    u.encrypted = set(sim.encrypted)
    u.beacon_due = dict(sim.beacon_due)
    u.dos_load = {}
    u.events = []
    return u
