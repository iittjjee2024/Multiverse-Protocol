"""
The Multiverse Protocol.

For an incident, the live network (attacker state, compromised hosts, defences) is forked into
parallel universes - one per candidate response strategy. Each universe is run forward with the
same traffic simulator (Monte Carlo, several seeds) and scored on ground-truth outcomes:
hosts compromised, data exfiltrated, ransomware spread, service availability and users affected.
The strategy with the lowest projected total loss is recommended.
"""
from __future__ import annotations

import statistics
import time

from .network import DEPENDS_ON, DEVICE_BY_ID, HOSTS, is_internal
from .response import ACTION_INFO, clone_sim

RUNS = 5
# Business impact model (1 simulation tick ~ 1 minute of business time)
COST = {"exfil_mb": 1800, "compromised": 15000, "encrypted": 60000, "customer_min": 8, "staff_min": 2,
        "recovery_min": 90, "residual_ip": 6000}


def candidate_strategies(inc: dict, det) -> list[dict]:
    alerts = [det.alerts[a] for a in inc["alert_ids"]]
    attackers = set(inc["attackers"])
    c2 = {a["dst"] for a in alerts if not is_internal(a["dst"]) and a["category"] in ("c2", "exfil")}
    infra = sorted(attackers | c2)
    compromised = list(inc["compromised"])
    cats = set(inc["categories"])
    victims = list(inc["victims"])
    r2l_targets = sorted({a["dst"] for a in alerts if a["category"] in ("r2l", "u2r") and is_internal(a["dst"])})
    dos_targets = sorted({a["dst"] for a in alerts if a["category"] == "dos" and is_internal(a["dst"])})

    block = [("block_ip", ip) for ip in infra]
    iso = [("isolate_host", h) for h in compromised]
    creds = [("reset_credentials", h) for h in sorted(set(r2l_targets) | set(compromised))]
    scrub = [("rate_limit", h) for h in dos_targets]

    S = [dict(name="Do nothing (observe)", icon="eye", actions=[],
              rationale="Baseline timeline: the attack plays out unopposed.")]
    if block:
        S.append(dict(name="Block attacker infrastructure", icon="wall", actions=block,
                      rationale=f"Firewall-block {len(infra)} hostile IP(s) incl. C2."))
    if scrub:
        S.append(dict(name="DDoS scrubbing", icon="filter", actions=scrub,
                      rationale="Rate-limit flood-like traffic while keeping the service online."))
        S.append(dict(name="Take target offline", icon="plug", actions=[("isolate_host", h) for h in dos_targets],
                      rationale="Isolate the flooded service entirely."))
    if iso:
        S.append(dict(name="Isolate compromised hosts", icon="lock", actions=iso,
                      rationale=f"Quarantine {len(compromised)} host(s) the attacker controls."))
    if creds:
        S.append(dict(name="Reset credentials & kill sessions", icon="key", actions=creds,
                      rationale="Revoke stolen credentials; evicts user-level footholds."))
    if block and creds:
        S.append(dict(name="Block IPs + reset credentials", icon="key", actions=block + creds,
                      rationale="Surgical: cut attacker access and invalidate stolen credentials, no downtime."))
    if block and scrub:
        S.append(dict(name="Block botnet + scrubbing", icon="filter", actions=block + scrub,
                      rationale="Drop known bots at the edge and scrub the rest."))
    full = block + iso + creds + scrub
    if len({a for a, _ in full}) > 1:
        S.append(dict(name="Full containment", icon="shield", actions=full,
                      rationale="Block infrastructure + quarantine + credential reset (+ scrubbing)."))
    wide = sorted(set(victims) | set(compromised))
    if len(wide) > len(compromised) and len(wide) > 1:
        S.append(dict(name="Scorched earth: isolate every affected host", icon="radiation",
                      actions=[("isolate_host", h) for h in wide],
                      rationale=f"Quarantine all {len(wide)} hosts touched by the attack."))
    seen, out = set(), []
    for s in S:
        key = tuple(sorted(s["actions"]))
        if key not in seen:
            seen.add(key)
            s["hostile"] = infra
            out.append(s)
    return out


def _down_hosts(sim, resp) -> set[str]:
    down = set(resp.isolated) | set(sim.encrypted)
    down |= {h for h, load in sim.dos_load.items() if load >= 10}
    return down


def _degraded(down: set[str]) -> set[str]:
    deg = set(down)
    for h, deps in DEPENDS_ON.items():
        if any(d in down for d in deps if d in ("db-01", "ad-01", "dns-01")):
            deg.add(h)
    return deg


def run_universe(sim, resp, strategy: dict, horizon: int, seed: int) -> dict:
    u = clone_sim(sim, seed)
    r = resp.fork()
    for kind, target in strategy["actions"]:
        r.apply(kind, target, u.t, actor="multiverse", sim=u)
    exfil = 0.0
    attack_delivered = legit_total = legit_dropped = 0
    customer_min = staff_min = 0
    peak_users = 0
    series_comp, series_exfil, series_avail = [], [], []
    total_crit = sum(DEVICE_BY_ID[h]["criticality"] for h in HOSTS)
    recent_attack = []
    for step in range(horizon):
        delivered, dropped = u.tick(r)
        recent_attack.append(sum(1 for f in delivered if f["truth"] == "attack"))
        for f in delivered:
            if f["truth"] == "attack":
                attack_delivered += 1
                if f["label"] == "exfiltration":
                    exfil += f["features"]["src_bytes"] / 1e6
            else:
                legit_total += 1
        for f in dropped:
            if f["truth"] == "normal":
                legit_total += 1
                legit_dropped += 1
        down = _down_hosts(u, r)
        deg = _degraded(down)
        customers = 500 if deg & {"web-01", "db-01"} else 0
        staff = 120 if deg & {"ad-01", "dns-01"} else min(120, sum(
            DEVICE_BY_ID[h]["users"] for h in deg if h.startswith("ws-")) + (60 if "mail-01" in deg else 0)
            + (40 if "file-01" in deg else 0))
        customer_min += customers
        staff_min += staff
        peak_users = max(peak_users, customers + staff)
        avail = 1 - sum(DEVICE_BY_ID[h]["criticality"] for h in deg if h in DEVICE_BY_ID) / total_crit
        series_comp.append(len([h for h in u.truth_compromised if h not in r.isolated]))
        series_exfil.append(round(exfil, 1))
        series_avail.append(round(avail * 100, 1))
    active_comp = [h for h in u.truth_compromised if h not in r.isolated and h not in u.encrypted]
    enc = sorted(u.encrypted - set(sim.encrypted))
    # hosts still quarantined at the end of the horizon stay down while they are re-imaged / verified
    newly_isolated = set(r.isolated) - set(resp.isolated)
    deg_end = _degraded(newly_isolated)
    cust_end = 500 if deg_end & {"web-01", "db-01"} else 0
    staff_end = 120 if deg_end & {"ad-01", "dns-01"} else min(120, sum(
        DEVICE_BY_ID[h]["users"] for h in deg_end if h.startswith("ws-")) + (60 if "mail-01" in deg_end else 0)
        + (40 if "file-01" in deg_end else 0))
    customer_min += cust_end * COST["recovery_min"]
    staff_min += staff_end * COST["recovery_min"]
    # threat actor infrastructure still able to reach us keeps its reconnaissance / access
    hostile = strategy.get("hostile", [])
    residual = sum(COST["residual_ip"] for ip in hostile if ip not in r.blocked) / max(1, len(hostile) ** 0.5)
    loss = {
        "residual_risk": residual,
        "data_breach": exfil * COST["exfil_mb"],
        "compromise": sum(COST["compromised"] * DEVICE_BY_ID[h]["criticality"] for h in u.truth_compromised),
        "ransomware": sum(COST["encrypted"] * DEVICE_BY_ID[h]["criticality"] for h in enc),
        "downtime": customer_min * COST["customer_min"] + staff_min * COST["staff_min"],
    }
    states = {}
    for h in HOSTS:
        if h in u.encrypted:
            states[h] = "encrypted"
        elif h in r.isolated:
            states[h] = "isolated"
        elif h in u.truth_compromised:
            states[h] = "compromised"
        else:
            states[h] = "healthy"
    tail = recent_attack[-8:]
    return {
        "exfil_mb": exfil, "compromised": len(u.truth_compromised), "active_footholds": len(active_comp),
        "encrypted": len(enc), "attack_delivered": attack_delivered,
        "collateral_pct": 100 * legit_dropped / max(legit_total, 1), "peak_users": peak_users,
        "availability": statistics.mean(series_avail) if series_avail else 100,
        "loss": loss, "total_loss": sum(loss.values()),
        "contained": not active_comp and sum(tail) <= 2 and not enc,
        "series": {"compromised": series_comp, "exfil": series_exfil, "availability": series_avail},
        "states": states, "events": u.events[-8:],
    }


def simulate(sim, resp, det, inc_view: dict) -> dict:
    t0 = time.time()
    inc = dict(inc_view)
    inc["alert_ids"] = det.incidents[inc_view["id"]]["alerts"]
    strategies = candidate_strategies(inc, det)
    remaining = 0
    for s in sim.scenarios:
        if s.status == "running":
            remaining = max(remaining, sum(p.duration for p in s.phases[s.idx:]) - s.tick_in_phase)
    horizon = max(30, min(75, remaining + 12))
    universes = []
    for i, st in enumerate(strategies):
        runs = [run_universe(sim, resp, st, horizon, seed=1000 + 17 * k + i) for k in range(RUNS)]
        avg = lambda key: statistics.mean(r[key] for r in runs)
        loss = {k: statistics.mean(r["loss"][k] for r in runs) for k in runs[0]["loss"]}
        med = sorted(runs, key=lambda r: r["total_loss"])[len(runs) // 2]
        universes.append({
            "id": i, "name": st["name"], "icon": st["icon"], "rationale": st["rationale"],
            "actions": [{"type": a, "target": t, "label": ACTION_INFO[a][0]} for a, t in st["actions"]],
            "metrics": {
                "total_loss": round(sum(loss.values())), "loss": {k: round(v) for k, v in loss.items()},
                "exfil_mb": round(avg("exfil_mb"), 1), "compromised": round(avg("compromised"), 1),
                "active_footholds": round(avg("active_footholds"), 1), "encrypted": round(avg("encrypted"), 1),
                "availability": round(avg("availability"), 1), "peak_users": round(avg("peak_users")),
                "collateral_pct": round(avg("collateral_pct"), 1),
                "containment_prob": round(sum(1 for r in runs if r["contained"]) / RUNS, 2),
                "attack_delivered": round(avg("attack_delivered")),
            },
            "series": med["series"], "states": med["states"], "events": med["events"],
        })
    baseline = universes[0]["metrics"]["total_loss"]
    ranked = sorted(universes, key=lambda u: (u["metrics"]["total_loss"], -u["metrics"]["availability"],
                                              len(u["actions"])))
    best = ranked[0]
    for rank, u in enumerate(ranked, 1):
        u["rank"] = rank
        u["loss_avoided"] = round(baseline - u["metrics"]["total_loss"])
        u["loss_avoided_pct"] = round(100 * (baseline - u["metrics"]["total_loss"]) / baseline, 1) if baseline else 0
    m = best["metrics"]
    if best["id"] == 0:
        reason = "No action outperforms observation; monitor and keep evidence."
    else:
        reason = (f"'{best['name']}' cuts projected loss by {best['loss_avoided_pct']}% "
                  f"(${best['loss_avoided']:,} avoided) with {m['availability']}% service availability, "
                  f"{m['peak_users']} users impacted and {round(m['containment_prob'] * 100)}% containment "
                  f"probability across {RUNS} simulated futures.")
    return {"incident_id": inc_view["id"], "fork_tick": sim.t, "horizon": horizon, "runs": RUNS,
            "universes": universes, "recommended": best["id"], "reason": reason,
            "compute_ms": round((time.time() - t0) * 1000)}
