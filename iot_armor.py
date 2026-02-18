"""
IoT Armor
===================================

This Flask app scans a local subnet to find physical security IoT devices
(cameras, hubs, dashboards, NVR-related devices).

"""

import os
import json
import ipaddress
import socket
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from io import BytesIO
from openpyxl import Workbook
from openpyxl.utils import get_column_letter
from docx import Document
from flask import Flask, request, redirect, url_for, render_template_string, flash

# ---------------------------------------------------------------------
# Optional libraries (app still runs if these are missing)
# ---------------------------------------------------------------------

SCAPY_AVAILABLE = True
try:
    # Scapy is used for ARP discovery (finding devices by IP/MAC)
    from scapy.all import ARP, Ether, srp  # type: ignore
except Exception:
    SCAPY_AVAILABLE = False

VENDOR_LOOKUP_AVAILABLE = True
try:
    # mac-vendor-lookup turns a MAC address into a manufacturer/vendor name
    from mac_vendor_lookup import MacLookup  # type: ignore
except Exception:
    VENDOR_LOOKUP_AVAILABLE = False

NMAP_AVAILABLE = True
try:
    # python-nmap uses system nmap for better port scanning (if installed)
    import nmap  # type: ignore
except Exception:
    NMAP_AVAILABLE = False


# ---------------------------------------------------------------------
# App config / constants
# ---------------------------------------------------------------------

APP_TITLE = "IoT Armor"
SCOPE_NOTE = "Physical security devices only: Cameras, Hubs, Dashboards (and related NVRs)."

# Local data storage (keeps results between page refreshes)
DATA_DIR = os.path.join(os.path.dirname(__file__), "iot_armor_data")
LATEST_SCAN_PATH = os.path.join(DATA_DIR, "latest_scan.json")
SCAN_HISTORY_PATH = os.path.join(DATA_DIR, "scan_history.jsonl")  # append-only logs

# Vendor keyword list used as a lightweight filter for security ecosystems
SECURITY_VENDOR_KEYWORDS = [
    "hikvision", "dahua", "axis", "hanwha", "avigilon", "ubiquiti", "unifi",
    "ring", "arlo", "nest", "google", "logitech", "wyze", "reolink",
    "amcrest", "lorex", "swann", "ezviz", "bosch", "verkada"
]

# Common ports seen on security cameras, NVRs, and dashboards
DEFAULT_PORTS = [22, 23, 80, 443, 554, 8000, 8080, 8443, 8554, 8899, 3702, 1900]

# ---------------------------------------------------------------------
# Risk rules
# ---------------------------------------------------------------------

PORT_RISK_WEIGHTS = {
    23: 5,     # Telnet (legacy + risky)
    80: 3,     # HTTP (unencrypted web UI)
    554: 3,    # RTSP (streaming)
    3702: 2,   # ONVIF discovery
    1900: 1,   # SSDP/UPnP discovery
    22: 1,     # SSH (not inherently bad, but still exposed)
    443: 0,    # HTTPS (preferred)
}

# Friendly names for ports displayed in the UI
SERVICE_NAMES = {
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    443: "HTTPS",
    554: "RTSP",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy/Alt",
    8443: "HTTPS-Alt",
    8554: "RTSP-Alt",
    8899: "Service-Alt",
    3702: "ONVIF",
    1900: "SSDP/UPnP",
}


def build_recommendations(open_ports: List[int], device_type: str, vendor: str) -> List[str]:
    """
    Convert what we detected into practical hardening steps.
    """
    recs: List[str] = []

    # Telnet
    if 23 in open_ports:
        recs.append("Disable Telnet (port 23). Use HTTPS/SSH or vendor app only.")
        recs.append("If Telnet is unavoidable, isolate it to a management VLAN and block it from guest/Wi-Fi segments.")

    # HTTP / HTTPS
    if 80 in open_ports and 443 not in open_ports:
        recs.append("Enable HTTPS (TLS) for the web interface and disable plain HTTP (port 80).")
    elif 80 in open_ports and 443 in open_ports:
        recs.append("If the device supports it, redirect HTTP → HTTPS (or disable HTTP after validating HTTPS works).")

    # RTSP
    if 554 in open_ports or 8554 in open_ports:
        recs.append("Disable RTSP if you don’t use it. If you do, require auth and restrict access to trusted hosts/VLANs.")

    # ONVIF
    if 3702 in open_ports:
        recs.append("Disable ONVIF if not needed. If needed, set strong ONVIF credentials and keep discovery on a secure VLAN.")

    # UPnP / SSDP
    if 1900 in open_ports:
        recs.append("Disable UPnP/SSDP on the device and router unless you have a clear reason to keep it on.")

    # General best practices
    recs.append("Change default/admin credentials and use a strong unique password (or MFA if supported).")
    recs.append("Update device firmware to the latest stable vendor release.")
    recs.append("Put cameras/hubs on an IoT VLAN and block inbound access from guest networks.")
    recs.append("Turn off services you aren’t using.")

    # Vendor-specific nudge (best effort)
    v = (vendor or "").lower()
    if any(k in v for k in ["hikvision", "dahua", "reolink", "amcrest"]):
        recs.append("Check the vendor hardening guide: disable legacy protocols, enforce strong auth, and lock down streaming ports.")

    # De-dup while preserving order
    seen = set()
    out: List[str] = []
    for r in recs:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def risk_score(open_ports: List[int], vendor: str, device_type: str) -> Tuple[int, str]:
    """
    Returns (score, level) where level is Low/Medium/High.
    """
    score = 0
    ports = set(open_ports)

    # Port-based scoring
    for p in ports:
        score += PORT_RISK_WEIGHTS.get(p, 1)  # unknown open port adds small risk

    # Unknown vendor adds uncertainty
    if not vendor or vendor.strip() == "Unknown":
        score += 2

    # Web UI without HTTPS is extra risky
    if 80 in ports and 443 not in ports:
        score += 2

    # Telnet + RTSP open together is a bad combo
    if 23 in ports and (554 in ports or 8554 in ports):
        score += 2

    if score <= 3:
        return score, "Low"
    if score <= 7:
        return score, "Medium"
    return score, "High"


def is_security_vendor(vendor: str) -> bool:
    """
    Simple vendor keyword match. This is not perfect, just a helpful filter.
    """
    v = (vendor or "").lower()
    return any(k in v for k in SECURITY_VENDOR_KEYWORDS)


def classify_device(vendor: str, open_ports: List[int]) -> str:
    """
    Best-effort classification for the UI based on vendor/ports.
    """
    v = (vendor or "").lower()
    ports = set(open_ports)

    # camera-like
    if 554 in ports or 8554 in ports or 3702 in ports:
        return "Camera"

    # hub/dashboard-ish (rough heuristic)
    if 80 in ports and 443 in ports:
        return "Dashboard/Hub"

    # vendor hint
    if any(k in v for k in ["ring", "arlo", "nest", "wyze", "reolink", "amcrest", "lorex", "swann", "ezviz", "hikvision", "dahua", "axis"]):
        return "Camera"

    return "Security Device"


# --------------------------------------------------------------------
# Time formatting (store UTC, display local)
# --------------------------------------------------------------------

def format_ts_local(ts_iso: str) -> str:
    """
    Convert ISO timestamp stored in UTC into a local time string.
    Example output: "Jan 24, 2026 11:07 AM"
    """
    if not ts_iso or ts_iso == "No scans yet":
        return "No scans yet"

    try:
        ts_iso = ts_iso.replace("Z", "+00:00")
        dt = datetime.fromisoformat(ts_iso)

        # If timezone is missing, assume UTC
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        local_dt = dt.astimezone()
        return local_dt.strftime("%b %d, %Y %I:%M %p")
    except Exception:
        return ts_iso


# --------------------------------------------------------------------
# Network scanning
# --------------------------------------------------------------------

def arp_discover(subnet_cidr: str, timeout: int = 2) -> List[Dict]:
    """
    ARP scan using Scapy.
    Requires elevated privileges on many OSes.
    Returns: [{ip, mac}, ...]
    """
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy not available. Install scapy or use an alternative discovery method.")

    # Validate subnet
    ipaddress.ip_network(subnet_cidr, strict=False)

    arp = ARP(pdst=subnet_cidr)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    answered, _ = srp(packet, timeout=timeout, verbose=False)
    results = []
    for _, rcv in answered:
        results.append({"ip": rcv.psrc, "mac": rcv.hwsrc})
    return results


def vendor_lookup(mac: str, cache: Dict[str, str], mac_lookup_obj: Optional[object]) -> str:
    """
    Look up vendor based on MAC address. Uses an in-memory cache to avoid repeats.
    """
    mac_norm = (mac or "").strip().upper()
    if not mac_norm:
        return "Unknown"

    if mac_norm in cache:
        return cache[mac_norm]

    if not VENDOR_LOOKUP_AVAILABLE or mac_lookup_obj is None:
        cache[mac_norm] = "Unknown"
        return "Unknown"

    try:
        v = mac_lookup_obj.lookup(mac_norm)
        v = v.strip() if v else "Unknown"
    except Exception:
        v = "Unknown"

    cache[mac_norm] = v
    return v


def port_scan_socket(ip: str, ports: List[int], timeout: float = 0.35) -> List[int]:
    """
    Simple TCP connect scan using sockets.
    """
    open_ports: List[int] = []
    for p in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                res = s.connect_ex((ip, p))
                if res == 0:
                    open_ports.append(p)
        except Exception:
            continue
    return sorted(open_ports)


def port_scan_nmap(ip: str, ports: List[int]) -> List[int]:
    """
    Uses python-nmap + system nmap for better detection when available.
    """
    if not NMAP_AVAILABLE:
        return port_scan_socket(ip, ports)

    port_str = ",".join(str(p) for p in ports)
    scanner = nmap.PortScanner()
    args = f"-Pn -T4 -p {port_str}"
    scanner.scan(ip, arguments=args)

    open_ports: List[int] = []
    try:
        tcp_dict = scanner[ip].get("tcp", {})
        for p, info in tcp_dict.items():
            if info.get("state") == "open":
                open_ports.append(int(p))
    except Exception:
        return port_scan_socket(ip, ports)
    return sorted(open_ports)


def scan_security_devices(subnet_cidr: str, ports: Optional[List[int]] = None) -> Dict:
    """
    Full scan pipeline:
    - ARP discovery
    - vendor lookup
    - port scan
    - classify + risk score + recommendations
    - filter to physical security device scope (best effort)
    """
    ports = ports or DEFAULT_PORTS
    ts = datetime.now(timezone.utc).isoformat()

    # Prep vendor lookup (optional)
    mac_cache: Dict[str, str] = {}
    mac_lookup_obj = None
    if VENDOR_LOOKUP_AVAILABLE:
        try:
            mac_lookup_obj = MacLookup()
            # mac_lookup_obj.update_vendors()  # optional refresh
        except Exception:
            mac_lookup_obj = None

    discovered = arp_discover(subnet_cidr)
    devices: List[Dict] = []

    for d in discovered:
        ip = d["ip"]
        mac = d["mac"]
        vendor = vendor_lookup(mac, mac_cache, mac_lookup_obj)

        open_ports = port_scan_nmap(ip, ports) if NMAP_AVAILABLE else port_scan_socket(ip, ports)
        dtype = classify_device(vendor, open_ports)

        score, level = risk_score(open_ports, vendor, dtype)
        recs = build_recommendations(open_ports, dtype, vendor)

        device = {
            "ip": ip,
            "mac": mac,
            "vendor": vendor,
            "device_type": dtype,
            "open_ports": open_ports,
            "open_services": [SERVICE_NAMES.get(p, f"Port {p}") for p in open_ports],
            "risk_score": score,
            "risk_level": level,
            "recommendations": recs,
        }

        # Keep if vendor indicates security ecosystem OR ports indicate camera-like services
        keep = (
            is_security_vendor(vendor)
            or (554 in open_ports)
            or (3702 in open_ports)
            or dtype in ["Camera", "Dashboard/Hub", "Security Device"]
        )
        if keep:
            devices.append(device)

    # Sort by risk desc
    devices.sort(key=lambda x: (x["risk_score"], x["ip"]), reverse=True)

    # Summary used by the dashboard metrics
    summary = {
        "total_devices": len(devices),
        "high_risk": sum(1 for x in devices if x["risk_level"] == "High"),
        "medium_risk": sum(1 for x in devices if x["risk_level"] == "Medium"),
        "low_risk": sum(1 for x in devices if x["risk_level"] == "Low"),
        "avg_risk": round(sum(x["risk_score"] for x in devices) / len(devices), 2) if devices else 0,
    }

    return {
        "app": APP_TITLE,
        "scope": SCOPE_NOTE,
        "timestamp_utc": ts,   # stored in UTC for consistent logs
        "subnet": subnet_cidr,
        "ports_scanned": ports,
        "summary": summary,
        "devices": devices,
    }


def ensure_data_dir():
    """Create the data directory if it doesn't exist."""
    os.makedirs(DATA_DIR, exist_ok=True)


def save_latest(scan: Dict):
    """Save the latest scan as a JSON file (overwritten each scan)."""
    ensure_data_dir()
    with open(LATEST_SCAN_PATH, "w", encoding="utf-8") as f:
        json.dump(scan, f, indent=2)


def append_history(scan: Dict):
    """Append scan result to history file (JSONL: one JSON object per line)."""
    ensure_data_dir()
    with open(SCAN_HISTORY_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(scan) + "\n")


def load_latest() -> Optional[Dict]:
    """Load the most recent scan file (if it exists)."""
    if not os.path.exists(LATEST_SCAN_PATH):
        return None
    with open(LATEST_SCAN_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def load_history(limit: int = 50) -> List[Dict]:
    """Load last N entries from the history log."""
    if not os.path.exists(SCAN_HISTORY_PATH):
        return []
    rows: List[Dict] = []
    with open(SCAN_HISTORY_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    return rows[-limit:]

def safe_int(x, default=0) -> int:
    try:
        return int(x)
    except Exception:
        return default


def safe_float(x, default=0.0) -> float:
    try:
        return float(x)
    except Exception:
        return default


def flatten_history(history: List[Dict]) -> Tuple[List[Dict], List[Dict]]:
    """
    Creates two flattened views of history:
      1) scan_rows: one row per scan (summary-level)
      2) device_rows: one row per device per scan (detail-level)
    """
    scan_rows: List[Dict] = []
    device_rows: List[Dict] = []

    for item in history:
        ts_utc = item.get("timestamp_utc", "")
        ts_local = format_ts_local(ts_utc) if ts_utc else "Unknown"
        subnet = item.get("subnet", "")
        ports = item.get("ports_scanned", [])

        s = item.get("summary", {}) or {}
        scan_rows.append({
            "Scan Time (Local)": ts_local,
            "Subnet": subnet,
            "Devices Found": safe_int(s.get("total_devices", 0)),
            "High Risk": safe_int(s.get("high_risk", 0)),
            "Medium Risk": safe_int(s.get("medium_risk", 0)),
            "Low Risk": safe_int(s.get("low_risk", 0)),
            "Avg Risk Score": safe_float(s.get("avg_risk", 0.0)),
            "Ports Scanned": ", ".join(str(p) for p in ports) if isinstance(ports, list) else str(ports),
        })

        for d in (item.get("devices", []) or []):
            device_rows.append({
                "Scan Time (Local)": ts_local,
                "Device Type": d.get("device_type", ""),
                "Vendor": d.get("vendor", ""),
                "IP": d.get("ip", ""),
                "MAC": d.get("mac", ""),
                "Risk Level": d.get("risk_level", ""),
                "Risk Score": safe_int(d.get("risk_score", 0)),
                "Open Ports": ", ".join(str(p) for p in (d.get("open_ports", []) or [])),
                "Open Services": " • ".join(d.get("open_services", []) or []),
            })

    return scan_rows, device_rows


def autosize_worksheet_columns(ws) -> None:
    """Simple Excel column autosize so files are readable."""
    for col in ws.columns:
        max_len = 0
        col_letter = get_column_letter(col[0].column)
        for cell in col:
            try:
                max_len = max(max_len, len(str(cell.value)) if cell.value is not None else 0)
            except Exception:
                continue
        ws.column_dimensions[col_letter].width = min(max(10, max_len + 2), 60)



# --------------------------------------------------------------------
# Flask UI
# --------------------------------------------------------------------

app = Flask(__name__)
app.secret_key = os.environ.get("IOT_ARMOR_SECRET", "dev-secret-change-me")

BASE_CSS = """
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 0; background: #f6f8fb; color: #0b1220; }
  .topbar { background: #0b3a66; color: white; padding: 16px 20px; display: flex; align-items: center; justify-content: space-between; }
  .title { font-weight: 700; letter-spacing: 0.2px; }
  .scope { font-size: 12px; opacity: 0.9; }
  .wrap { max-width: 1100px; margin: 18px auto; padding: 0 16px; }
  .tabs { display: flex; gap: 10px; margin: 10px 0 18px; }
  .tab a { display: inline-block; padding: 10px 12px; border-radius: 10px; background: #e7eef7; color: #0b3a66; text-decoration: none; font-weight: 650; }
  .tab a.active { background: #0b3a66; color: white; }
  .grid { display: grid; grid-template-columns: 1fr 1fr 1fr 1fr; gap: 10px; margin-bottom: 14px; }
  .card { background: white; border-radius: 14px; padding: 14px; box-shadow: 0 1px 10px rgba(11,18,32,0.06); }
  .metric { font-size: 12px; opacity: 0.75; }
  .metricv { font-size: 22px; font-weight: 750; margin-top: 2px; }
  .row { display: flex; gap: 10px; align-items: flex-end; flex-wrap: wrap; }
  input, button, select { padding: 10px 10px; border-radius: 10px; border: 1px solid #cbd6e2; font-size: 14px; }
  button { background: #0b3a66; border: 1px solid #0b3a66; color: white; font-weight: 650; cursor: pointer; }
  button.secondary { background: white; color: #0b3a66; }
  table { width: 100%; border-collapse: collapse; overflow: hidden; border-radius: 14px; background: white; box-shadow: 0 1px 10px rgba(11,18,32,0.06); }
  th, td { padding: 12px 10px; border-bottom: 1px solid #edf2f7; text-align: left; font-size: 14px; vertical-align: top; }
  th { background: #f2f6fb; color: #0b3a66; font-weight: 750; }
  .pill { display: inline-block; padding: 4px 10px; border-radius: 999px; font-weight: 750; font-size: 12px; }
  .low { background: #e9f7ef; color: #1e6b3a; }
  .med { background: #fff5db; color: #7a5b00; }
  .high { background: #ffe6e6; color: #8b1a1a; }
  .muted { opacity: 0.75; }
  .flash { background: #fff5db; border: 1px solid #f3d77b; padding: 10px 12px; border-radius: 12px; margin: 10px 0; }
  .fixcards { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .fixcard { background: white; border-radius: 16px; padding: 14px; box-shadow: 0 1px 10px rgba(11,18,32,0.06); border-left: 8px solid #cbd6e2; }
  .fixcard.high { border-left-color: #e04b4b; }
  .fixcard.med { border-left-color: #f2b705; }
  .fixcard.low { border-left-color: #28a745; }
  .fixhdr { display:flex; justify-content:space-between; gap:10px; align-items:flex-start; }
  .fixname { font-weight: 800; }
  .fixmeta { font-size: 12px; opacity: 0.8; margin-top: 2px; }
  ul { margin: 8px 0 0 18px; }
  .small { font-size: 12px; }
  .footer { margin: 16px 0 30px; font-size: 12px; opacity: 0.7; }
  @media (max-width: 900px) {
    .grid { grid-template-columns: 1fr 1fr; }
    .fixcards { grid-template-columns: 1fr; }
  }
  code { background: #f2f6fb; padding: 2px 6px; border-radius: 8px; }
a { color: #0b3a66; }
a:hover { text-decoration: underline; }
</style>
"""

LAYOUT = """
<!doctype html>
<html>
  <head>
    <meta charset="utf-8"/>
    <meta name="viewport" content="width=device-width, initial-scale=1"/>
    <title>{{title}}</title>
    """ + BASE_CSS + """
  </head>
  <body>
    <div class="topbar">
      <div>
        <div class="title">
            {{app_title}}
            <span class="muted" style="font-weight:500;"> | Local Physical Security Scanner</span>
        </div>
      </div>
    </div>

    <div class="wrap">
      {% with messages = get_flashed_messages() %}
        {% if messages %}
          {% for m in messages %}
            <div class="flash">{{m}}</div>
          {% endfor %}
        {% endif %}
      {% endwith %}

      <div class="tabs">
        <div class="tab"><a class="{{'active' if active_tab=='dashboard' else ''}}" href="{{url_for('dashboard')}}">Dashboard</a></div>
        <div class="tab"><a class="{{'active' if active_tab=='recommendations' else ''}}" href="{{url_for('recommendations')}}">Recommendations</a></div>
        <div class="tab"><a class="{{'active' if active_tab=='reports' else ''}}" href="{{url_for('reports')}}">Reports</a></div>
      </div>

      {{body|safe}}

      <div class="footer">
  IoT Armor performs non-intrusive security scans intended for authorized local networks only.
      </div>
    </div>
  </body>
</html>
"""


def pill_class(level: str) -> str:
    """Map risk labels to CSS classes."""
    return "high" if level == "High" else "med" if level == "Medium" else "low"


@app.route("/", methods=["GET"])
def root():
    """Redirect base URL to the dashboard."""
    return redirect(url_for("dashboard"))


@app.route("/scan", methods=["POST"])
def scan():
    """
    Run a scan when the user submits a subnet from the dashboard form.
    """
    subnet = request.form.get("subnet", "").strip()
    if not subnet:
        flash("Enter a subnet like 192.168.1.0/24")
        return redirect(url_for("dashboard"))

    try:
        ipaddress.ip_network(subnet, strict=False)
    except Exception:
        flash("Invalid subnet. Example: 192.168.1.0/24")
        return redirect(url_for("dashboard"))

    try:
        flash("Scanning… (timing depends on subnet size)")
        scan_result = scan_security_devices(subnet)
        save_latest(scan_result)
        append_history(scan_result)
        flash(f"Scan complete: {scan_result['summary']['total_devices']} security devices found.")
    except PermissionError:
        flash("Permission error: ARP scanning may require admin/root. Run as Administrator or use sudo.")
    except Exception as e:
        flash(f"Scan failed: {e}")

    return redirect(url_for("dashboard"))


@app.route("/dashboard", methods=["GET"])
def dashboard():
    """
    Main dashboard page. Shows summary metrics and a device table.
    Timestamp is shown in local time for readability.
    """
    latest = load_latest()
    subnet_default = latest["subnet"] if latest else "192.168.1.0/24"

    if latest:
        s = latest["summary"]
        devices = latest["devices"]
        ts = format_ts_local(latest["timestamp_utc"])
    else:
        s = {"total_devices": 0, "high_risk": 0, "medium_risk": 0, "low_risk": 0, "avg_risk": 0}
        devices = []
        ts = "No scans yet"

    body = render_template_string(
        """
        <div class="card">
          <div style="font-weight:850; font-size:16px;">Quick Start</div>
          <div class="muted small" style="margin-top:6px;">
            1) Enter your network range (subnet) and click <b>Scan Network</b>.<br/>
            2) Review any <b>High</b> risk devices first.<br/>
            3) Go to <b>Recommendations</b> for step-by-step fixes.
          </div>
          <div class="muted small" style="margin-top:8px;">
            Subnet examples: <code>192.168.1.0/24</code>, <code>10.0.0.0/24</code>
          </div>
        </div>

        <div style="height:12px;"></div>

        <div class="row">
          <form method="post" action="{{url_for('scan')}}">
            <input name="subnet"
                   value="{{subnet_default}}"
                   placeholder="Example: 192.168.1.0/24"
                   style="min-width: 220px;" />
            <button type="submit">Scan Network</button>
          </form>
        </div>

        <div style="height:12px;"></div>

        <div class="grid">
          <div class="card"><div class="metric">Devices Found</div><div class="metricv">{{s.total_devices}}</div></div>
          <div class="card"><div class="metric">High Risk</div><div class="metricv">{{s.high_risk}}</div></div>
          <div class="card"><div class="metric">Medium Risk</div><div class="metricv">{{s.medium_risk}}</div></div>
          <div class="card"><div class="metric">Avg Risk Score</div><div class="metricv">{{s.avg_risk}}</div></div>
        </div>

        <div class="muted small">Last scan (Local): {{ts}}</div>
        <div style="height:10px;"></div>

        <table>
          <thead>
            <tr>
              <th>Device</th>
              <th>IP / MAC</th>
              <th>Open Ports</th>
              <th>Risk</th>
            </tr>
          </thead>
          <tbody>
            {% for d in devices %}
              <tr>
                <td>
                  <div style="font-weight:800;">{{d.device_type}}</div>
                  <div class="muted small">{{d.vendor}}</div>
                </td>
                <td>
                  <div>{{d.ip}}</div>
                  <div class="muted small">{{d.mac}}</div>
                </td>
                <td>
                  {% if d.open_ports %}
                    <div>{{ d.open_ports | join(", ") }}</div>
                    <div class="muted small">{{ d.open_services | join(" • ") }}</div>
                  {% else %}
                    <span class="muted">No common ports detected</span>
                  {% endif %}
                </td>
                <td>
                  <span class="pill {{pill_class(d.risk_level)}}">{{d.risk_level}}</span>
                  <div class="muted small">Score: {{d.risk_score}}</div>
                </td>
              </tr>
            {% endfor %}

            {% if devices|length == 0 %}
              <tr>
                <td colspan="4" class="muted">
                  No scan results yet. Enter your subnet above and click <b>Scan Network</b>.
                </td>
              </tr>
            {% endif %}
          </tbody>
        </table>
        """,
        s=s,
        devices=devices,
        ts=ts,
        subnet_default=subnet_default,
        pill_class=pill_class,
    )

    return render_template_string(
        LAYOUT,
        title=f"{APP_TITLE} — Dashboard",
        app_title=APP_TITLE,
        scope=SCOPE_NOTE,
        active_tab="dashboard",
        body=body,
    )

@app.route("/recommendations", methods=["GET"])
def recommendations():
    """
    Shows fix cards per device with the top recommended actions.
    """
    latest = load_latest()
    devices = latest["devices"] if latest else []

    body = render_template_string("""
      <div class="card">
        <div style="font-weight:850; font-size:16px;">Fix-It Cards</div>
        <div class="muted small">Actionable recommendations generated from detected exposure (ports/services) for cameras, hubs, and dashboards.</div>
      </div>

      <div style="height:12px;"></div>

      <div class="fixcards">
        {% for d in devices %}
          {% set cls = pill_class(d.risk_level) %}
          <div class="fixcard {{cls}}" id="{{d.ip}}">
            <div class="fixhdr">
              <div>
                <div class="fixname">{{d.device_type}} • {{d.ip}}</div>
                <div class="fixmeta">{{d.vendor}} • MAC {{d.mac}}</div>
              </div>
              <div style="text-align:right;">
                <span class="pill {{cls}}">{{d.risk_level}}</span>
                <div class="muted small">Score: {{d.risk_score}}</div>
              </div>
            </div>

            <div style="height:8px;"></div>

            <div class="small"><b>Detected Exposure</b></div>
            {% if d.open_ports %}
              <div class="muted small">Open: {{ d.open_ports | join(", ") }} • {{ d.open_services | join(" • ") }}</div>
            {% else %}
              <div class="muted small">No common ports detected (limited scan scope)</div>
            {% endif %}

            <div style="height:8px;"></div>

            <div class="small"><b>Recommended Fixes</b></div>
            <ul class="small">
              {% for r in d.recommendations[:6] %}
                <li>{{r}}</li>
              {% endfor %}
            </ul>

            <div style="height:10px;"></div>
            <div class="row">
              <button class="secondary" type="button" onclick="alert('Placeholder: mark this card for later in a future version.')">Fix Later</button>
              <button type="button" onclick="alert('Placeholder: mark resolved in a future version (would update logs).')">Mark Resolved</button>
            </div>
          </div>
        {% endfor %}

        {% if devices|length == 0 %}
          <div class="card muted">No scan results yet. Go to Dashboard → Scan Network.</div>
        {% endif %}
      </div>
    """, devices=devices, pill_class=pill_class)

    return render_template_string(LAYOUT, title=f"{APP_TITLE} — Recommendations", app_title=APP_TITLE, scope=SCOPE_NOTE, active_tab="recommendations", body=body)


@app.route("/reports", methods=["GET"])
def reports():
    """
    Report page with trend chart (Chart.js) and export links.
    Shows timestamps in local time for readability.
    """
    latest = load_latest()
    history = load_history(limit=30)

    # Build trend series (timestamp -> avg risk, high risk count)
    labels: List[str] = []
    avg_series: List[float] = []
    high_series: List[int] = []

    for item in history:
        ts_utc = item.get("timestamp_utc", "")
        try:
            # Normalize + parse ISO time, then convert to local
            ts_utc = ts_utc.replace("Z", "+00:00")
            dt = datetime.fromisoformat(ts_utc)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            labels.append(dt.astimezone().strftime("%b %d"))
        except Exception:
            labels.append("Scan")

        s_item = item.get("summary", {}) or {}
        avg_series.append(float(s_item.get("avg_risk", 0) or 0))
        high_series.append(int(s_item.get("high_risk", 0) or 0))

    # Latest summary + timestamp for top cards
    if latest:
        s = latest.get("summary", {}) or {"total_devices": 0, "high_risk": 0, "medium_risk": 0, "low_risk": 0, "avg_risk": 0}
        ts = format_ts_local(latest.get("timestamp_utc", ""))
    else:
        s = {"total_devices": 0, "high_risk": 0, "medium_risk": 0, "low_risk": 0, "avg_risk": 0}
        ts = "No scans yet"

    body = render_template_string("""
      <div class="grid">
        <div class="card">
          <div class="metric">Last Scan (Local)</div>
          <div class="metricv" style="font-size:16px;">{{ts}}</div>
        </div>
        <div class="card">
          <div class="metric">Devices</div>
          <div class="metricv">{{s.total_devices}}</div>
        </div>
        <div class="card">
          <div class="metric">High Risk</div>
          <div class="metricv">{{s.high_risk}}</div>
        </div>
        <div class="card">
          <div class="metric">Avg Risk</div>
          <div class="metricv">{{s.avg_risk}}</div>
        </div>
      </div>

      <div class="card">
        <div style="font-weight:850;">Risk Trend (last {{labels|length}} scans)</div>
        <div class="muted small">Charts are rendered in the browser using Chart.js.</div>
        <div style="height:12px;"></div>
        <canvas id="trend" height="90"></canvas>
      </div>

      <div style="height:12px;"></div>

      <div class="card">
        <div style="font-weight:850; font-size:16px;">Download Reports</div>
        <div class="muted small" style="margin-top:6px;">
          Save your scan results to review later or attach to an assignment.
        </div>

        <div style="height:12px;"></div>

        <div class="row">
          <a href="{{url_for('download_latest')}}" style="text-decoration:none;">
            <button type="button" class="secondary">
              Download Latest Scan (JSON)
            </button>
          </a>

          <a href="{{url_for('download_history')}}" style="text-decoration:none;">
            <button type="button" class="secondary">
              Download Scan History (JSONL)
            </button>
          </a>

          <a href="{{url_for('download_history_xlsx')}}" style="text-decoration:none;">
            <button type="button">
              Download History (Excel)
            </button>
          </a>

          <a href="{{url_for('download_history_docx')}}" style="text-decoration:none;">
            <button type="button" class="secondary">
              Download History (Word)
            </button>
          </a>
        </div>

        <div style="height:12px;"></div>

        <div class="card" style="background:#f2f6fb; box-shadow:none;">
          <div class="small" style="font-weight:800;">What you get</div>
          <ul class="small muted" style="margin-top:8px;">
            <li><b>Latest Scan (JSON)</b>: most recent scan data (best for troubleshooting).</li>
            <li><b>Scan History (JSONL)</b>: running log of scans (one scan per line).</li>
            <li><b>History (Excel)</b>: easy to read, filter, and sort (recommended for most users).</li>
            <li><b>History (Word)</b>: printable report format (good for submissions).</li>
          </ul>
          <div class="small muted" style="margin-top:10px;">
            Tip: Excel/Word files are the easiest option for non-technical users.
          </div>
        </div>
      </div>

      <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
      <script>
        const labels = {{labels|tojson}};
        const avgSeries = {{avg_series|tojson}};
        const highSeries = {{high_series|tojson}};

        const ctx = document.getElementById('trend');
        new Chart(ctx, {
          type: 'line',
          data: {
            labels: labels,
            datasets: [
              { label: 'Avg Risk', data: avgSeries, tension: 0.25 },
              { label: 'High-Risk Devices', data: highSeries, tension: 0.25 }
            ]
          },
          options: {
            responsive: true,
            plugins: { legend: { display: true } },
            scales: { y: { beginAtZero: true } }
          }
        });
      </script>
    """, s=s, ts=ts, labels=labels, avg_series=avg_series, high_series=high_series)

    return render_template_string(
        LAYOUT,
        title=f"{APP_TITLE} — Reports",
        app_title=APP_TITLE,
        scope=SCOPE_NOTE,
        active_tab="reports",
        body=body
    )

@app.route("/download/latest", methods=["GET"])
def download_latest():
    """Download the latest scan JSON."""
    latest = load_latest()
    if not latest:
        flash("No latest scan to download yet.")
        return redirect(url_for("reports"))
    return (json.dumps(latest, indent=2), 200, {
        "Content-Type": "application/json",
        "Content-Disposition": "attachment; filename=latest_scan.json"
    })


@app.route("/download/history", methods=["GET"])
def download_history():
    """Download scan history as JSONL (one JSON record per line)."""
    if not os.path.exists(SCAN_HISTORY_PATH):
        flash("No scan history yet.")
        return redirect(url_for("reports"))
    with open(SCAN_HISTORY_PATH, "r", encoding="utf-8") as f:
        content = f.read()
    return (content, 200, {
        "Content-Type": "application/jsonl",
        "Content-Disposition": "attachment; filename=scan_history.jsonl"
    })

@app.route("/download/history.xlsx", methods=["GET"])
def download_history_xlsx():
    """
    Download scan history in a user-friendly Excel format.
    Includes two sheets:
      - Scan Summary (one row per scan)
      - Devices (one row per device per scan)
    """
    history = load_history(limit=200)
    if not history:
        flash("No scan history yet.")
        return redirect(url_for("reports"))

    scan_rows, device_rows = flatten_history(history)

    wb = Workbook()

    # Sheet 1: Scan Summary
    ws1 = wb.active
    ws1.title = "Scan Summary"

    headers1 = list(scan_rows[0].keys()) if scan_rows else [
        "Scan Time (Local)", "Subnet", "Devices Found", "High Risk", "Medium Risk", "Low Risk", "Avg Risk Score", "Ports Scanned"
    ]
    ws1.append(headers1)
    for r in scan_rows:
        ws1.append([r.get(h, "") for h in headers1])
    autosize_worksheet_columns(ws1)

    # Sheet 2: Devices
    ws2 = wb.create_sheet("Devices")
    headers2 = list(device_rows[0].keys()) if device_rows else [
        "Scan Time (Local)", "Device Type", "Vendor", "IP", "MAC", "Risk Level", "Risk Score", "Open Ports", "Open Services"
    ]
    ws2.append(headers2)
    for r in device_rows:
        ws2.append([r.get(h, "") for h in headers2])
    autosize_worksheet_columns(ws2)

    bio = BytesIO()
    wb.save(bio)
    bio.seek(0)

    filename = "iot_armor_scan_history.xlsx"
    return (bio.getvalue(), 200, {
        "Content-Type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "Content-Disposition": f"attachment; filename={filename}"
    })

@app.route("/download/history.docx", methods=["GET"])
def download_history_docx():
    """
    Download scan history as a readable Word report.
    Includes a scan summary table + a 'high priority devices' table from the most recent scan.
    """
    history = load_history(limit=50)
    if not history:
        flash("No scan history yet.")
        return redirect(url_for("reports"))

    scan_rows, _device_rows = flatten_history(history)

    doc = Document()
    doc.add_heading("IoT Armor - Scan History Report", level=1)
    doc.add_paragraph(f"Generated: {datetime.now().astimezone().strftime('%Y-%m-%d %I:%M %p %Z')}")

    # Scan summary table
    doc.add_heading("Scan Summary", level=2)
    if scan_rows:
        table = doc.add_table(rows=1, cols=7)
        hdr = table.rows[0].cells
        hdr[0].text = "Scan Time (Local)"
        hdr[1].text = "Subnet"
        hdr[2].text = "Devices"
        hdr[3].text = "High"
        hdr[4].text = "Medium"
        hdr[5].text = "Low"
        hdr[6].text = "Avg Risk"

        for r in scan_rows:
            row = table.add_row().cells
            row[0].text = str(r.get("Scan Time (Local)", ""))
            row[1].text = str(r.get("Subnet", ""))
            row[2].text = str(r.get("Devices Found", ""))
            row[3].text = str(r.get("High Risk", ""))
            row[4].text = str(r.get("Medium Risk", ""))
            row[5].text = str(r.get("Low Risk", ""))
            row[6].text = str(r.get("Avg Risk Score", ""))
    else:
        doc.add_paragraph("No scan summary available.")

    # High priority devices from most recent scan
    doc.add_heading("Most Recent Scan - High Priority Devices", level=2)
    latest = history[-1] if history else None

    if latest:
        latest_ts = format_ts_local(latest.get("timestamp_utc", ""))
        doc.add_paragraph(f"Scan Time (Local): {latest_ts}")

        devices = latest.get("devices", []) or []
        devices = sorted(devices, key=lambda d: safe_int(d.get("risk_score", 0)), reverse=True)

        top = [d for d in devices if d.get("risk_level") in ("High", "Medium")][:15]
        if top:
            t2 = doc.add_table(rows=1, cols=6)
            h = t2.rows[0].cells
            h[0].text = "Device"
            h[1].text = "IP"
            h[2].text = "Vendor"
            h[3].text = "Risk"
            h[4].text = "Open Ports"
            h[5].text = "Top Recommendation"

            for d in top:
                row = t2.add_row().cells
                row[0].text = str(d.get("device_type", ""))
                row[1].text = str(d.get("ip", ""))
                row[2].text = str(d.get("vendor", ""))
                row[3].text = f"{d.get('risk_level','')} (Score {d.get('risk_score','')})"
                row[4].text = ", ".join(str(p) for p in (d.get("open_ports", []) or [])) or "None"

                recs = d.get("recommendations", []) or []
                row[5].text = recs[0] if recs else "N/A"
        else:
            doc.add_paragraph("No High/Medium risk devices were detected in the most recent scan.")
    else:
        doc.add_paragraph("No scan data available.")

    bio = BytesIO()
    doc.save(bio)
    bio.seek(0)

    filename = "iot_armor_scan_history_report.docx"
    return (bio.getvalue(), 200, {
        "Content-Type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "Content-Disposition": f"attachment; filename={filename}"
    })

if __name__ == "__main__":
    ensure_data_dir()
    print(f"{APP_TITLE} starting…")

    if not SCAPY_AVAILABLE:
        print("WARNING: scapy not available; install scapy for ARP discovery.")
    if not VENDOR_LOOKUP_AVAILABLE:
        print("WARNING: mac-vendor-lookup not available; vendor names will show as Unknown.")
    if not NMAP_AVAILABLE:
        print("NOTE: python-nmap not available; using socket-based port scan (slower/less accurate).")

    # Localhost-only by default (safer for a student project)
    app.run(host="127.0.0.1", port=5000, debug=True)


