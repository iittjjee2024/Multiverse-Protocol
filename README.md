# DOOMSDAY // The Multiverse Protocol

**Track 1: Project Doomsday.** An AI network defence prototype. It detects cyber attacks, identifies compromised machines and contains threats. Before it acts, it **forks the network into parallel universes** (one per response strategy), simulates each future, and recommends the one with the lowest total damage.

![Live dashboard](docs/screenshots/02_attack_live.png)

## What it does

| Capability | How |
|---|---|
| **Network intrusion detection** | Each connection is scored by a RandomForest classifier (normal / DoS / Probe / R2L / U2R) trained on the real **NSL-KDD** dataset |
| **Zero-day detection** | An IsolationForest trained on benign traffic only flags behaviour the classifier has never seen |
| **Behavioural rules** | Sliding-window detectors for port-scan fan-out, internal lateral movement, C2 beacon periodicity, exfiltration volume, SYN floods, failed logins and root shells |
| **Correlation** | Alerts are deduplicated and merged into incidents, mapped to the MITRE ATT&CK kill chain, and compromised hosts are inferred |
| **Network visualisation** | Live Cytoscape map of 25 devices across DMZ, servers, LAN and IoT, with threat actors, attack flows and device status |
| **⟁ Multiverse simulator** | Forks the live state into 5–8 strategy universes × 5 Monte-Carlo futures, then scores data stolen, hosts compromised, ransomware spread, service availability and users impacted |
| **Automated response** | Isolate host, firewall block, DDoS scrubbing and credential reset. One click, or fully autonomous mode. Audit log and Markdown incident report |

## Model results (real data)

From `models/metrics.json`, produced by `python ml/train.py`:

| Protocol | Detector | Attack detection | False-positive rate |
|---|---|---|---|
| Deployed (train + half of KDDTest+, evaluated on unseen half) | RandomForest | **97.4%** | **1.6%** (5-class accuracy 97.6%) |
| Official KDDTrain+ → KDDTest+ | RandomForest only | 60.2% | 2.7% |
| Official KDDTrain+ → KDDTest+ | **Hybrid (RF + IsolationForest)** | **72.7%** | 3.0% |

On the official split, the hybrid layer raises detection of *never-seen attack types* from 22.9% to 63.0%.

The live simulator only replays held-out records that the deployed model never trained on. In a 400-tick benign-only run (9,303 flows) the system raised **0 alerts**.

## Quick start

```bash
git clone https://github.com/iittjjee2024/Multiverse-Protocol.git
cd Multiverse-Protocol
python -m venv .venv
.venv\Scripts\activate            # Windows   (source .venv/bin/activate on Linux/macOS)
pip install -r requirements.txt
python run.py                     # downloads NSL-KDD + trains on first run (~40 s), then serves
```

Open **http://localhost:8000**.

Other commands:

```bash
python ml/train.py                # retrain models and regenerate metrics.json
python tests/test_engine.py       # headless end-to-end test of every scenario + multiverse
python tools/make_ppt.py          # regenerate the pitch deck in docs/
python tools/screenshots.py       # (needs `pip install playwright` + Chrome) capture UI screenshots
```

## Demo script (about 4 minutes)

1. **Baseline (20 s).** The map is all green, and benign traffic flows from staff, customers and SaaS. Point out the false-positive rate KPI and that no alerts fire.
2. **Port scan.** Click *Port Scan*. A red star (the threat actor) appears, DMZ servers turn orange, and alerts show `ML-RandomForest` plus `Rule-ServiceFanOut` with MITRE T1046.
3. **DDoS.** Click *DDoS Flood*. 14 botnet IPs flood web-01. Open the incident, click **Open Multiverse**, and show that "Take target offline" is worse than doing nothing, while "Block botnet + scrubbing" wins.
4. **☢ DOOMSDAY APT (main demo).** Click *Reset*, then *DOOMSDAY APT*. Narrate the kill chain as it lights up: recon → credential attack on the IT admin (ws-06) → privilege escalation → C2 beaconing → lateral movement into ad-01 / db-01 / file-01.
5. During lateral movement, click **Open Multiverse**. Seven universes appear:
   - *Do nothing*: about **$2.1M** loss, 400+ MB exfiltrated, 4 servers encrypted.
   - *Scorched earth*: threat stopped, but only 8% service availability.
   - *Full containment* (recommended): about **$45K**, 95% availability, 1 user impacted.
   Click **Apply recommended**. The narration shows *"NEUTRALIZED – attacker lost every foothold"*.
6. **Autonomy.** Reset, toggle **AUTO-RESPONSE**, and launch the APT again. The system responds on its own at initial access, before any server is touched.
7. Show the **AI Model** tab (confusion matrix, hybrid benchmark) and download the incident **Report**.

## Architecture

```
NSL-KDD ──► ml/train.py ──► models/ (RandomForest, IsolationForest, replay pool, metrics)
                                   │
backend/app/simulator.py ──flows──►│ detection.py (ML + anomaly + rules) ──► correlation / incidents / risk
     ▲  (enterprise digital twin)  │                                              │
     │                             ▼                                              ▼
response.py ◄── engine.py ◄── multiverse.py (fork twin × strategies × Monte Carlo) │
     │                                                                            │
     └──────────── main.py (FastAPI REST + WebSocket, 1 Hz) ──► frontend/ (Cytoscape.js, Chart.js)
```

| Path | Purpose |
|---|---|
| `ml/train.py` | Data download, training, evaluation under two protocols, replay pool |
| `backend/app/network.py` | Topology, device criticality, service dependencies, MITRE mapping |
| `backend/app/simulator.py` | Benign and attack traffic from real records; attack scenarios and kill-chain phases |
| `backend/app/detection.py` | Hybrid detection, alert aggregation, incident correlation, compromise inference |
| `backend/app/response.py` | Containment actions and their effect on traffic |
| `backend/app/multiverse.py` | Strategy generation, universe forking, business-impact scoring, ranking |
| `backend/app/engine.py` | Orchestration, KPIs, auto-response, reports |
| `backend/app/main.py` | API: `/api/state`, `/api/scenario/{recon,ddos,bruteforce,doomsday}`, `/api/action`, `/api/multiverse/{id}`, `/ws` |
| `frontend/` | Dashboard (no build step) |

### Business-impact model (multiverse scoring)

1 tick ≈ 1 minute of business time. Defaults are in `backend/app/multiverse.py → COST`:

- data exfiltrated: $1,800 per MB
- host compromised: $15,000 × criticality
- host encrypted by ransomware: $60,000 × criticality
- downtime: $8 per customer-minute, $2 per staff-minute (dependency-aware, so if the DB is down the web portal is degraded too)
- hosts still quarantined at the end need about 90 minutes to restore
- attacker infrastructure that is never blocked adds a residual-risk cost

## Honest limitations

- Traffic is **simulated** by replaying real NSL-KDD connection records onto a virtual topology. NSL-KDD has no IPs or timestamps. C2 beaconing and exfiltration flows are synthesised and caught by behavioural rules, not by the ML model.
- NSL-KDD is a dated benchmark. Next steps are CIC-IDS2017 / UNSW-NB15 and live Zeek / NetFlow capture.
- Response actions affect the simulated network only. They are not pushed to real firewalls.
- Cost figures are illustrative defaults and should be calibrated per organisation.

## Dataset

NSL-KDD, Canadian Institute for Cybersecurity, University of New Brunswick: https://www.unb.ca/cic/datasets/nsl.html
(mirror used for download: github.com/defcom17/NSL_KDD)
