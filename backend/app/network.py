"""Static description of the simulated enterprise network (the 'prime universe')."""
from __future__ import annotations

# criticality: 1-5, users: people who depend on the device, data: sensitive data value (1-10)
DEVICES = [
    # --- core / edge ---
    dict(id="internet", name="Internet", ip="0.0.0.0/0", type="cloud", zone="internet", x=520, y=30),
    dict(id="fw-01", name="Edge Firewall", ip="10.0.0.1", type="firewall", zone="core", x=520, y=120,
         criticality=5, users=0, data=0, os="pfSense 2.7"),
    dict(id="core-sw", name="Core Switch", ip="10.0.0.2", type="switch", zone="core", x=520, y=205,
         criticality=5, users=0, data=0, os="Cisco IOS-XE"),
    dict(id="dmz-sw", name="DMZ Switch", ip="10.0.1.1", type="switch", zone="dmz", x=140, y=300),
    dict(id="srv-sw", name="Server Switch", ip="10.0.2.1", type="switch", zone="servers", x=420, y=300),
    dict(id="lan-sw", name="LAN Switch", ip="10.0.3.1", type="switch", zone="lan", x=730, y=300),
    dict(id="iot-sw", name="IoT Switch", ip="10.0.4.1", type="switch", zone="iot", x=980, y=300),
    # --- DMZ ---
    dict(id="web-01", name="Customer Web Portal", ip="10.0.1.10", type="server", zone="dmz", x=60, y=400,
         criticality=5, users=500, data=3, os="Ubuntu 22.04 / nginx", services=["http", "https"]),
    dict(id="mail-01", name="Mail Server", ip="10.0.1.20", type="server", zone="dmz", x=140, y=400,
         criticality=4, users=120, data=4, os="Postfix / Dovecot", services=["smtp", "pop_3", "imap4"]),
    dict(id="dns-01", name="DNS Resolver", ip="10.0.1.30", type="server", zone="dmz", x=220, y=400,
         criticality=4, users=120, data=1, os="BIND 9", services=["domain_u"]),
    # --- Servers ---
    dict(id="db-01", name="Customer Database", ip="10.0.2.10", type="database", zone="servers", x=330, y=400,
         criticality=5, users=500, data=10, os="PostgreSQL 15", services=["sql"]),
    dict(id="file-01", name="File Server", ip="10.0.2.20", type="server", zone="servers", x=390, y=400,
         criticality=4, users=120, data=7, os="Windows Server 2022", services=["ftp", "ftp_data", "smb"]),
    dict(id="ad-01", name="Domain Controller", ip="10.0.2.30", type="server", zone="servers", x=450, y=400,
         criticality=5, users=120, data=8, os="Windows Server 2022 AD", services=["ldap", "kerberos"]),
    dict(id="backup-01", name="Backup Server", ip="10.0.2.40", type="server", zone="servers", x=510, y=400,
         criticality=3, users=0, data=9, os="Veeam B&R", services=["backup"]),
]

_WS_OWNERS = ["R. Sharma (HR)", "P. Iyer (Sales)", "K. Mehta (Sales)", "A. Rao (Finance)",
              "S. Khan (Finance)", "J. Dsouza (IT Admin)", "N. Gupta (Eng)", "V. Reddy (Eng)",
              "M. Das (Support)", "T. Nair (Exec)"]
for i, owner in enumerate(_WS_OWNERS, start=1):
    DEVICES.append(dict(
        id=f"ws-{i:02d}", name=f"Workstation - {owner}", ip=f"10.0.3.{10 + i}", type="workstation",
        zone="lan", x=620 + ((i - 1) % 5) * 55, y=400 if i <= 5 else 465,
        criticality=3 if "Admin" in owner or "Exec" in owner or "Finance" in owner else 2,
        users=1, data=4 if "Finance" in owner or "Exec" in owner else 2, os="Windows 11",
        services=["rdp"]))

DEVICES += [
    dict(id="cam-01", name="CCTV Camera Lobby", ip="10.0.4.11", type="iot", zone="iot", x=945, y=400,
         criticality=1, users=0, data=1, os="Embedded Linux"),
    dict(id="cam-02", name="CCTV Camera Vault", ip="10.0.4.12", type="iot", zone="iot", x=1015, y=400,
         criticality=2, users=0, data=1, os="Embedded Linux"),
    dict(id="prn-01", name="Network Printer", ip="10.0.4.21", type="iot", zone="iot", x=945, y=465,
         criticality=1, users=40, data=1, os="HP FutureSmart"),
    dict(id="hvac-01", name="HVAC Controller", ip="10.0.4.31", type="iot", zone="iot", x=1015, y=465,
         criticality=2, users=0, data=0, os="BACnet Controller"),
]

for d in DEVICES:
    d.setdefault("criticality", 1)
    d.setdefault("users", 0)
    d.setdefault("data", 0)
    d.setdefault("os", "-")
    d.setdefault("services", [])

DEVICE_BY_ID = {d["id"]: d for d in DEVICES}
DEVICE_BY_IP = {d["ip"]: d for d in DEVICES}
INFRA = {"internet", "fw-01", "core-sw", "dmz-sw", "srv-sw", "lan-sw", "iot-sw"}
HOSTS = [d["id"] for d in DEVICES if d["id"] not in INFRA]
WORKSTATIONS = [h for h in HOSTS if h.startswith("ws-")]
SERVERS = [h for h in HOSTS if DEVICE_BY_ID[h]["zone"] in ("dmz", "servers")]

ZONE_SWITCH = {"dmz": "dmz-sw", "servers": "srv-sw", "lan": "lan-sw", "iot": "iot-sw"}
LINKS = [("internet", "fw-01"), ("fw-01", "core-sw")] + [("core-sw", s) for s in ZONE_SWITCH.values()]
for d in DEVICES:
    if d["id"] not in INFRA:
        LINKS.append((ZONE_SWITCH[d["zone"]], d["id"]))

# Business service dependencies: if any dependency is down, the dependant is degraded.
DEPENDS_ON = {
    "web-01": ["db-01", "dns-01"],
    **{ws: ["ad-01", "dns-01", "file-01", "mail-01"] for ws in WORKSTATIONS},
    "mail-01": ["ad-01", "dns-01"],
    "file-01": ["ad-01"],
    "prn-01": ["ad-01"],
}

# Which internal service a benign KDD record maps to
SERVICE_TO_HOST = {
    "http": "web-01", "http_443": "web-01", "smtp": "mail-01", "pop_3": "mail-01",
    "imap4": "mail-01", "domain_u": "dns-01", "domain": "dns-01", "ftp": "file-01",
    "ftp_data": "file-01", "ldap": "ad-01", "sql_net": "db-01", "telnet": "file-01",
}

PUBLIC_WEB = [f"{a}.{b}.{c}.{d}" for a, b, c, d in [
    (142, 250, 77, 14), (151, 101, 1, 69), (104, 16, 132, 229), (13, 107, 42, 14),
    (52, 95, 110, 1), (172, 217, 160, 78), (23, 45, 12, 9), (99, 86, 33, 105),
    (31, 13, 71, 36), (157, 240, 22, 35), (20, 190, 159, 4), (34, 117, 59, 81)]]

MITRE = {
    "probe": ("T1046", "Network Service Discovery", "Reconnaissance"),
    "dos": ("T1498", "Network Denial of Service", "Impact"),
    "r2l": ("T1110", "Brute Force / Remote Exploitation", "Initial Access"),
    "u2r": ("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation"),
    "lateral": ("T1021", "Remote Services (Lateral Movement)", "Lateral Movement"),
    "c2": ("T1071", "Application Layer Protocol (C2 Beaconing)", "Command & Control"),
    "exfil": ("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
    "anomaly": ("T0000", "Unclassified Behavioural Anomaly", "Anomaly"),
}
KILL_CHAIN = ["Reconnaissance", "Initial Access", "Privilege Escalation", "Lateral Movement",
              "Command & Control", "Exfiltration", "Impact"]


def is_internal(node: str) -> bool:
    return node in DEVICE_BY_ID and node != "internet"
