"""Generate the hackathon deck:  python tools/make_ppt.py  ->  docs/Doomsday_Multiverse_Protocol.pptx"""
import json
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
SHOTS = ROOT / "docs" / "screenshots"
M = json.loads((ROOT / "models" / "metrics.json").read_text())
OB = M["official_benchmark"]
pct = lambda v: f"{v * 100:.1f}%"

BG, PANEL, LINE = RGBColor(0x06, 0x0A, 0x13), RGBColor(0x0E, 0x16, 0x26), RGBColor(0x1C, 0x2A, 0x44)
TXT, MUT = RGBColor(0xD7, 0xE3, 0xF4), RGBColor(0x8B, 0x9B, 0xB6)
ACC, ACC2, RED, OK, WARN = (RGBColor(0x38, 0xBD, 0xF8), RGBColor(0xA7, 0x8B, 0xFA), RGBColor(0xEF, 0x44, 0x44),
                            RGBColor(0x22, 0xC5, 0x5E), RGBColor(0xEA, 0xB3, 0x08))

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]


def bg(slide):
    f = slide.background.fill
    f.solid()
    f.fore_color.rgb = BG


def box(slide, x, y, w, h, fill=PANEL, line=LINE, shape=MSO_SHAPE.ROUNDED_RECTANGLE, lw=1):
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
        s.line.width = Pt(lw)
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = 0.08
    s.shadow.inherit = False
    return s


def text(slide, x, y, w, h, runs, size=14, color=TXT, bold=False, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP,
         font="Segoe UI", spacing=1.1):
    """runs: str | list of paragraphs; paragraph = str | list of (text, {opts})"""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Inches(0.05)
    tf.margin_top = tf.margin_bottom = Inches(0.02)
    paras = runs if isinstance(runs, list) else [runs]
    for i, para in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = spacing
        parts = para if isinstance(para, list) else [(para, {})]
        for t, o in parts:
            r = p.add_run()
            r.text = t
            r.font.name = o.get("font", font)
            r.font.size = Pt(o.get("size", size))
            r.font.bold = o.get("bold", bold)
            r.font.color.rgb = o.get("color", color)
        if isinstance(para, list) and para and "space" in para[0][1]:
            p.space_before = Pt(para[0][1]["space"])
    return tb


def header(slide, num, title, kicker):
    bg(slide)
    box(slide, 0, 0, 13.333, 0.08, fill=ACC2, line=None, shape=MSO_SHAPE.RECTANGLE)
    text(slide, 0.6, 0.35, 9, 0.35, f"{num:02d}  //  {kicker.upper()}", size=12, color=ACC2, bold=True,
         font="Consolas")
    text(slide, 0.6, 0.65, 12, 0.7, title, size=30, bold=True)
    text(slide, 4.5, 7.05, 8.5, 0.3, "TEAM DYNAMICDUNES  //  DOOMSDAY MULTIVERSE PROTOCOL", size=9, color=MUT, align=PP_ALIGN.RIGHT,
         font="Consolas")


def bullets(slide, x, y, w, h, items, size=14, gap=7, icon="▸", icolor=ACC):
    paras = []
    for it in items:
        if isinstance(it, tuple):
            head, body = it
            paras.append([(icon + " ", {"color": icolor, "space": gap}), (head, {"bold": True}),
                          (("  " + body) if body else "", {"color": MUT, "size": size - 1})])
        else:
            paras.append([(icon + " ", {"color": icolor, "space": gap}), (it, {})])
    return text(slide, x, y, w, h, paras, size=size)


def card(slide, x, y, w, h, title, items, accent=ACC, size=12.5):
    box(slide, x, y, w, h)
    box(slide, x, y + 0.12, 0.06, h - 0.24, fill=accent, line=None, shape=MSO_SHAPE.RECTANGLE)
    text(slide, x + 0.22, y + 0.12, w - 0.35, 0.4, title, size=15, bold=True, color=accent)
    bullets(slide, x + 0.22, y + 0.5, w - 0.35, h - 0.6, items, size=size, gap=4, icolor=accent)


def stat(slide, x, y, w, value, label, color=ACC):
    box(slide, x, y, w, 1.0)
    text(slide, x, y + 0.08, w, 0.5, value, size=26, bold=True, color=color, align=PP_ALIGN.CENTER, font="Consolas")
    text(slide, x + 0.1, y + 0.6, w - 0.2, 0.35, label, size=10.5, color=MUT, align=PP_ALIGN.CENTER)


def picture(slide, path, x, y, w=None, h=None):
    if not Path(path).exists():
        return None
    p = slide.shapes.add_picture(str(path), Inches(x), Inches(y), Inches(w) if w else None, Inches(h) if h else None)
    p.line.color.rgb = LINE
    return p


# ============================================================== 0. Title
s = prs.slides.add_slide(BLANK)
bg(s)
picture(s, SHOTS / "02_attack_live.png", 7.6, 1.2, w=5.6)
ov = box(s, 0, 0, 13.333, 7.5, fill=BG, line=None, shape=MSO_SHAPE.RECTANGLE)
ov.fill.fore_color.rgb = BG
from pptx.oxml.ns import qn  # translucent overlay so the screenshot reads as a backdrop
sf = ov.fill._xPr.find(qn("a:solidFill"))
clr = sf[0]
a = clr.makeelement(qn("a:alpha"), {"val": "38000"})
clr.append(a)
box(s, 0, 0, 0.12, 7.5, fill=RED, line=None, shape=MSO_SHAPE.RECTANGLE)
text(s, 0.8, 1.2, 8, 0.4, "TRACK 1  //  PROJECT DOOMSDAY", size=14, color=ACC2, bold=True, font="Consolas")
text(s, 0.8, 1.8, 11, 1.2, "DOOMSDAY", size=66, bold=True)
text(s, 0.8, 2.85, 11, 0.8, "The Multiverse Protocol", size=36, bold=True, color=ACC2)
text(s, 0.8, 3.8, 6.4, 1.4, "AI network defence that detects attacks, pinpoints compromised machines and "
     "simulates parallel futures to choose the best containment before acting.", size=17, color=TXT)
text(s, 0.8, 5.4, 8, 0.5, [[("Team  ", {"color": MUT, "size": 14}), ("DynamicDunes", {"bold": True, "size": 22})]], size=14)
text(s, 0.8, 5.9, 8, 0.4, "github.com/iittjjee2024/Multiverse-Protocol", size=13, color=ACC, font="Consolas")

# ============================================================== 1. Problem
s = prs.slides.add_slide(BLANK)
header(s, 1, "Attacks spread in minutes. Responses are guesswork.", "Problem statement")
card(s, 0.6, 1.6, 4.0, 3.05, "Detection gap", [
    ("Signatures miss new attacks.", "On the official NSL-KDD benchmark a classic supervised model detects only "
     f"{pct(OB['novel_attacks_detection']['random_forest'])} of attack types it never saw in training."),
    ("Alert fatigue.", "Thousands of raw alerts per day bury the few that matter; analysts miss the kill chain."),
], accent=RED, size=13.5)
card(s, 4.85, 1.6, 4.0, 3.05, "Visibility gap", [
    ("Which machine is compromised?", "Flat alert lists do not show where the attacker is or where they move next."),
    ("Lateral movement is invisible", "until the attacker reaches domain controllers, databases and backups."),
], accent=WARN, size=13.5)
card(s, 9.1, 1.6, 3.65, 3.05, "Decision gap", [
    ("Isolate too little:", "the attacker spreads, data is stolen, ransomware fires."),
    ("Isolate too much:", "you shut the business down yourself."),
    ("No way to test a response", "before you commit to it on the live network."),
], accent=ACC2, size=13.5)
for i, (v, l, c) in enumerate([
        (pct(OB["novel_attacks_detection"]["random_forest"]), "of never-seen attack types caught by a supervised-only model (NSL-KDD benchmark)", RED),
        ("~60 s", "for an unopposed APT in our twin to go from recon to ransomware on 4 servers", WARN),
        ("$2.09M", "projected loss of that APT if nobody acts, versus $45K with the right containment", ACC2)]):
    x = 0.6 + i * 4.1
    box(s, x, 4.8, 3.9, 1.4)
    text(s, x + 0.15, 4.88, 3.6, 0.6, v, size=28, bold=True, color=c, font="Consolas")
    text(s, x + 0.15, 5.5, 3.6, 0.7, l, size=11.5, color=MUT)
box(s, 0.6, 6.4, 12.15, 0.5, fill=RGBColor(0x1E, 0x1B, 0x4B), line=ACC2)
text(s, 0.75, 6.43, 11.9, 0.45, [[("Core challenge: ", {"bold": True, "color": ACC2}),
     ("detect threats, identify compromised systems, and choose the containment that minimises total damage, "
      "fast enough to stop the kill chain.", {})]], size=14, anchor=MSO_ANCHOR.MIDDLE)

# ============================================================== 2. Solution
s = prs.slides.add_slide(BLANK)
header(s, 2, "Detect  →  Correlate  →  Simulate futures  →  Respond", "Proposed solution & key features")
feats = [
    ("Hybrid AI detection", f"RandomForest attack classifier + IsolationForest zero-day detector + behavioural rules, "
                            f"trained on {M['train_records']:,} real NSL-KDD connections."),
    ("Live network map", "25-device enterprise digital twin; devices turn suspicious / under attack / compromised "
                         "in real time; attack paths and threat actors drawn live."),
    ("Kill-chain correlation", "Alerts are merged into incidents mapped to MITRE ATT&CK, from recon to ransomware; "
                               "compromised hosts inferred automatically."),
    ("⟁ Multiverse simulator", "Forks the live network into parallel universes, one per response strategy, "
                               "runs Monte-Carlo futures and ranks them by projected loss."),
    ("Automated response", "Isolate host, firewall block, DDoS scrubbing, credential reset. One click or fully "
                           "autonomous, with audit log and downloadable incident report."),
]
bullets(s, 0.6, 1.55, 5.6, 4.6, feats, size=13.5, gap=9, icolor=ACC2)
picture(s, SHOTS / "02_attack_live.png", 6.45, 1.5, w=5.3)
picture(s, SHOTS / "04_multiverse.png", 9.45, 3.45, w=3.3)
text(s, 6.45, 4.95, 2.9, 0.5, "Live map during an APT (left) and the Multiverse ranking response strategies (right)", size=10, color=MUT)
stat(s, 0.6, 6.0, 1.95, pct(M["classifier"]["accuracy"]), "5-class accuracy (held-out)", ACC)
stat(s, 2.7, 6.0, 1.95, pct(M["binary"]["random_forest"]["false_positive_rate"]), "false-positive rate", OK)
stat(s, 4.8, 6.0, 1.95, "7/7", "kill-chain stages detected", RED)
stat(s, 6.9, 6.0, 1.95, "<0.3 s", "to simulate 7 universes × 5 futures", ACC2)
stat(s, 9.0, 6.0, 1.95, "97.8%", "projected loss avoided (APT demo)", OK)
stat(s, 11.1, 6.0, 1.65, "1 click", "containment", WARN)

# ============================================================== 3. Architecture
s = prs.slides.add_slide(BLANK)
header(s, 3, "Technology stack & architecture", "Technology stack used")


def node(x, y, w, h, title, sub, color):
    b = box(s, x, y, w, h, line=color, lw=1.5)
    text(s, x + 0.1, y + 0.07, w - 0.2, 0.35, title, size=13, bold=True, color=color)
    text(s, x + 0.1, y + 0.4, w - 0.2, h - 0.45, sub, size=10.5, color=MUT, spacing=1.0)
    return b


def arrow(x1, y1, x2, y2, color=MUT):
    c = s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = color
    c.line.width = Pt(1.75)
    ln = c.line._get_or_add_ln()
    ln.append(ln.makeelement(qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"}))


node(0.5, 1.6, 2.5, 1.15, "NSL-KDD dataset", f"{M['train_records'] + M['test_records']:,} labelled\n"
     "connections · 41 features", MUT)
node(0.5, 3.15, 2.5, 1.35, "Training pipeline", "scikit-learn · one-hot + log/scale\nRandomForest (160 trees)\n"
     "IsolationForest (benign-only)", ACC2)
node(0.5, 4.9, 2.5, 1.2, "Traffic simulator", "Replays held-out real records\nonto the enterprise twin\n+ C2 / exfil stages", WARN)
node(3.6, 3.0, 2.8, 1.75, "Detection engine", "1. RF attack classifier\n2. IF zero-day anomaly\n3. Rules: fan-out, beacon,\n"
     "   exfil volume, SYN flood", RED)
node(7.0, 3.0, 2.6, 1.75, "Correlation", "Sliding windows · dedup\nIncidents · risk scores\nMITRE ATT&CK kill chain\n"
     "compromise inference", ACC)
node(7.0, 5.15, 2.6, 1.25, "Response engine", "Isolate · block · scrub ·\ncredential reset · audit log", OK)
node(3.6, 5.15, 2.8, 1.25, "⟁ Multiverse engine", "Fork twin → N strategies × Monte-\nCarlo futures → business-impact score", ACC2)
node(10.2, 1.6, 2.6, 1.3, "FastAPI server", "REST + WebSocket push\nasync 1 Hz event loop", ACC)
node(10.2, 3.3, 2.6, 1.9, "SOC dashboard", "Cytoscape.js network map\nChart.js analytics\nIncidents · Multiverse ·\n"
     "Model · Response log", OK)
node(10.2, 5.6, 2.6, 0.8, "Incident reports", "Markdown export", MUT)
arrow(1.75, 2.75, 1.75, 3.15)
arrow(3.0, 3.8, 3.6, 3.85, ACC2)
arrow(3.0, 5.5, 3.6, 4.4, WARN)
arrow(6.4, 3.85, 7.0, 3.85, RED)
arrow(8.3, 4.75, 8.3, 5.15, ACC)
arrow(7.0, 5.75, 6.4, 5.75, OK)
arrow(6.4, 5.95, 7.0, 5.95, ACC2)
arrow(9.6, 3.6, 10.2, 2.4, ACC)
arrow(11.5, 2.9, 11.5, 3.3, ACC)
arrow(11.5, 5.2, 11.5, 5.6, MUT)
arrow(9.6, 5.75, 10.2, 4.6, OK)
text(s, 3.6, 1.55, 6.2, 1.3, [
    [("Stack  ", {"bold": True, "color": ACC2}), ("Python 3.11 · FastAPI · Uvicorn · WebSockets", {})],
    [("ML  ", {"bold": True, "color": ACC2}), ("scikit-learn · pandas · NumPy · joblib", {})],
    [("UI  ", {"bold": True, "color": ACC2}), ("HTML/CSS/JS · Cytoscape.js · Chart.js (no build step)", {})],
    [("Data  ", {"bold": True, "color": ACC2}), ("NSL-KDD (UNB CIC) real labelled intrusion traffic", {})],
], size=12.5, spacing=1.15)

# ============================================================== 4. Challenges
s = prs.slides.add_slide(BLANK)
header(s, 4, "Challenges we hit, and how we solved them", "Challenges faced during development")
ch = [
    ("Zero-day attacks broke the model", f"KDDTest+ contains attack types absent from training: accuracy fell to "
     f"{pct(OB['classifier']['accuracy'])}. Added a benign-only IsolationForest layer: zero-day detection "
     f"{pct(OB['novel_attacks_detection']['random_forest'])} → {pct(OB['novel_attacks_detection']['hybrid'])}.", RED),
    ("Extreme class imbalance", "U2R is <0.1% of training data. Used balanced class weights plus rule detectors "
     "(root shell, failed logins) so rare, high-impact attacks are not missed.", WARN),
    ("Alert fatigue / false positives", "Per-flow false alarms (~2–3%) would flood analysts. Repeat thresholds, "
     "deduplication and incident correlation: 0 alerts over 9,303 benign flows in a 400-tick baseline run.", ACC),
    ("Dataset has no IPs or timing", "NSL-KDD rows are anonymous. We replay held-out real records onto a live "
     "topology and synthesise C2 beaconing / exfiltration caught by behavioural rules.", ACC2),
    ("Scoring 'the best response' fairly", "Must punish under- AND over-reaction. Built a business-impact model "
     "(data loss, ransomware, downtime per user-minute, recovery) with Monte-Carlo futures.", OK),
    ("Real-time performance", "ML inference + correlation at 1 Hz, and a full multiverse fork (7 strategies × 5 "
     "futures) in under 0.3 s, so auto-response can act within one tick.", ACC),
]
for i, (t, b, c) in enumerate(ch):
    x = 0.6 + (i % 3) * 4.1
    y = 1.65 + (i // 3) * 2.65
    box(s, x, y, 3.9, 2.45)
    box(s, x, y, 3.9, 0.07, fill=c, line=None, shape=MSO_SHAPE.RECTANGLE)
    text(s, x + 0.2, y + 0.2, 3.5, 0.5, t, size=15, bold=True, color=c)
    text(s, x + 0.2, y + 0.75, 3.5, 1.65, b, size=12, color=TXT, spacing=1.12)

# ============================================================== 5. Future scope
s = prs.slides.add_slide(BLANK)
header(s, 5, "From hackathon prototype to production platform", "Future scope & scalability")
card(s, 0.6, 1.65, 3.95, 2.45, "Real traffic ingestion", [
    "Zeek / Suricata / NetFlow / eBPF sensors feed the same pipeline",
    "Retrain on CIC-IDS2017, UNSW-NB15 + customer data",
], accent=ACC)
card(s, 4.7, 1.65, 3.95, 2.45, "Smarter AI", [
    "Graph neural networks on traffic graphs",
    "Sequence models for slow, stealthy APTs",
    "Online learning from analyst feedback",
], accent=ACC2)
card(s, 8.8, 1.65, 3.95, 2.45, "Smarter multiverse", [
    "Reinforcement-learning response policies",
    "Attacker behaviour from MITRE ATT&CK groups",
    "Per-organisation cost calibration",
], accent=RED)
card(s, 0.6, 4.3, 3.95, 2.45, "Integrations", [
    "SIEM: Splunk, Elastic, Wazuh",
    "Firewalls / EDR / cloud security groups via API",
    "LLM copilot that explains incidents",
], accent=OK)
card(s, 4.7, 4.3, 8.05, 2.45, "Scalability path", [
    ("Streaming:", "Kafka / Redpanda between sensors and stateless detector workers that scale horizontally"),
    ("Model serving:", "ONNX-exported models, batched inference, GPU optional"),
    ("Multi-tenant SaaS:", "one cloud console, lightweight edge sensor per site; multiverse jobs on a worker pool"),
    ("Data:", "time-series store (ClickHouse / TimescaleDB) for flows; Postgres for incidents and audit"),
], accent=WARN, size=12)

# ============================================================== 6. Business model
s = prs.slides.add_slide(BLANK)
header(s, 6, "Who pays, and how we get adopted", "Business model & adoption strategy")
card(s, 0.6, 1.65, 4.0, 2.6, "Target customers", [
    "SMBs & mid-market with no 24×7 SOC",
    "MSSPs managing many client networks",
    "Hospitals, colleges, smart factories (IoT/OT)",
], accent=ACC)
tiers = [("Community", "Free", "Open-source detector + simulator, 1 network", MUT),
         ("Pro", "$3 / device / mo", "Live sensors, alerts, multiverse, 1-click response", ACC2),
         ("Enterprise / MSSP", "Custom", "Auto-response, integrations, multi-tenant, on-prem", OK)]
for i, (n, p, d, c) in enumerate(tiers):
    x = 4.85 + i * 2.65
    box(s, x, 1.65, 2.5, 2.6, line=c, lw=1.5)
    text(s, x + 0.15, 1.8, 2.2, 0.4, n, size=14, bold=True, color=c)
    text(s, x + 0.15, 2.25, 2.2, 0.5, p, size=16, bold=True, font="Consolas")
    text(s, x + 0.15, 2.85, 2.2, 1.3, d, size=11.5, color=MUT)
card(s, 0.6, 4.45, 6.0, 2.35, "Adoption strategy", [
    ("Open-core:", "free community edition builds trust and contributors"),
    ("Plug-and-play sensor:", "deployed in under an hour on a SPAN port"),
    ("Channel:", "MSSPs and ISPs resell to their SMB customers"),
    ("Pilots:", "free 30-day pilot with colleges and hospitals"),
], accent=OK, size=12)
card(s, 6.75, 4.45, 6.0, 2.35, "Extra revenue & differentiation", [
    ("Cyber-range edition:", "multiverse as a SOC training / tabletop-exercise tool for universities"),
    ("Compliance reporting:", "one-click incident reports for CERT-In 6-hour reporting"),
    ("Why we win:", "only tool that shows the cost of each response before you act"),
], accent=ACC2, size=12)

# ============================================================== 7. Thank you
s = prs.slides.add_slide(BLANK)
bg(s)
box(s, 0, 0, 0.12, 7.5, fill=ACC2, line=None, shape=MSO_SHAPE.RECTANGLE)
text(s, 0.9, 2.2, 11.5, 1.2, "Thank you", size=60, bold=True)
text(s, 0.9, 3.4, 11.5, 0.6, "Every incident has many futures. We help you pick the right one.", size=22,
     color=ACC2)
text(s, 0.9, 4.6, 11.5, 0.4, "Live demo:  python run.py  →  http://localhost:8000", size=15, color=ACC,
     font="Consolas")
text(s, 0.9, 5.05, 11.5, 0.4, "Questions?", size=15, color=MUT)
text(s, 0.9, 6.3, 11.5, 0.5, [[("Team  ", {"color": MUT, "size": 14}), ("DynamicDunes", {"bold": True, "size": 20, "color": ACC2})]], size=14)

out = ROOT / "docs" / "Doomsday_Multiverse_Protocol.pptx"
prs.save(out)
print("Saved", out)
