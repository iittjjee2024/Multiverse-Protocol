"""Headless end-to-end test of the engine (no browser needed).  python tests/test_engine.py"""
import sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.engine import Engine

def run(e, n):
    for _ in range(n):
        m = e.step()
    return m

e = Engine()
t0 = time.time()
run(e, 30)
k = e.kpi()
print(f"baseline 30 ticks: {time.time()-t0:.2f}s alerts={k['alerts']} fp_rate={k['false_pos_rate']} incidents={len(e.incidents())}")
for a in list(e.det.alerts.values())[:5]:
    print("  FP?", a["title"], a["src"], a["dst"], a["detectors"], a["confidence"])

for key, ticks in [("recon", 14), ("ddos", 12), ("bruteforce", 14)]:
    e.reset(); run(e, 5); e.sim.start(key); run(e, ticks)
    k = e.kpi(); inc = e.incidents()
    for a in e.det.alerts.values():
        print("    alert", a["title"], a["src"], "->", a["dst"], a["detectors"], a["count"], "inc", a["incident"])
    print(f"\n[{key}] det_rate={k['detection_rate']} alerts={k['alerts']} incidents={[(i['id'], i['title'], i['severity'], i['status']) for i in inc]}")
    print("   compromised(det)=", dict(e.det.compromised), " truth=", e.sim.truth_compromised)
    if inc:
        mv = e.run_multiverse(inc[0]["id"])
        for u in sorted(mv["universes"], key=lambda u: u["rank"]):
            m = u["metrics"]
            print(f"     #{u['rank']} {u['name']:<42} loss=${m['total_loss']:>9,} avail={m['availability']}% users={m['peak_users']} contain={m['containment_prob']}")

# Doomsday: run until lateral movement, then fork the multiverse
e.reset(); run(e, 5); e.sim.start("doomsday")
for i in range(60):
    e.step()
    sc = e.sim.scenarios[0]
    if sc.phase and sc.phase.stage == "Lateral Movement" and sc.tick_in_phase > 4:
        break
k = e.kpi(); inc = e.incidents()
print(f"\n[doomsday @T+{e.sim.t}] det_rate={k['detection_rate']} defcon={k['defcon']} truth={e.sim.truth_compromised} det={list(e.det.compromised)}")
for i in inc:
    print("  INC", i["id"], i["title"], i["severity"], i["status"], i["stages"], "attackers", i["attackers"], "comp", i["compromised"])
main = inc[0]
t0 = time.time()
mv = e.run_multiverse(main["id"])
print(f"  multiverse {time.time()-t0:.2f}s horizon={mv['horizon']}")
for u in sorted(mv["universes"], key=lambda u: u["rank"]):
    m = u["metrics"]
    print(f"   #{u['rank']} {u['name']:<45} loss=${m['total_loss']:>9,} exfil={m['exfil_mb']:>6}MB comp={m['compromised']} enc={m['encrypted']} avail={m['availability']}% users={m['peak_users']} contain={m['containment_prob']}")
print("  REC:", mv["reason"])
e.apply_universe(main["id"], mv["recommended"])
run(e, 40)
print("  after apply: truth=", e.sim.truth_compromised, "encrypted=", e.sim.encrypted, "scenario=", e.sim.active())
print("  events:", [x["text"] for x in e.sim.events[-6:]])
print(e.report(main["id"])[:600])
