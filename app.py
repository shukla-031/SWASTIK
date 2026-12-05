"""
SWASTIK Kill Chain IDS  -  Flask backend
----------------------------------------
Run (as Administrator on Windows / with sudo on Linux):

    python app.py                       # live capture, then open http://localhost:5000
    python app.py --pcap sample.pcap    # replay a capture file (no admin needed, safe for demos)

Only use this on networks and machines you own or are authorised to monitor.
"""

import argparse
import json
import os
import queue
import socket
import ipaddress
import statistics
import threading
import time
import re
import traceback
from collections import defaultdict, deque
from datetime import datetime
from functools import lru_cache

import psutil
from flask import Flask, Response, jsonify, render_template, request
from scapy.all import (AsyncSniffer, sniff, conf, get_if_list,
                       IP, IPv6, TCP, UDP, ICMP, Raw, DNSQR)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
ALERT_LOG_PATH = os.path.join(BASE_DIR, "alerts.jsonl")

# =========================
# CONFIG (editable in config.json - handy to change thresholds during a viva)
# =========================
DEFAULT_CONFIG = {
    "whitelist": [],              # IPs to ignore completely, e.g. router, DNS server, NTP
    "ignore_local_source": False, # True = this machine's own traffic only checked for C2 / exfiltration
    "alert_cooldown": 5,          # seconds between identical (source, attack) alerts
    "port_scan_ports": 15,        # distinct ports probed within 10 s
    "host_sweep_hosts": 10,       # distinct hosts pinged within 10 s
    "dns_enum_queries": 40,       # DNS queries within 10 s
    "dns_tunnel_len": 60,         # query name length considered suspicious
    "dns_tunnel_count": 5,        # long queries within 60 s
    "brute_attempts": 15,         # SYNs to one login port within 30 s
    "shell_attempts": 3,          # SYNs to suspicious ports within 60 s
    "beacon_min_events": 6,       # connections needed before judging regularity
    "beacon_max_jitter": 0.15,    # stdev/mean of gaps below this = beaconing
    "exfil_bytes": 10 * 1024 * 1024,
    "exfil_window": 30,
}


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                cfg.update(json.load(f))
        else:
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(DEFAULT_CONFIG, f, indent=2)
    except Exception as e:
        print(f"[config] could not read/write config.json, using defaults: {e}")
    return cfg


CONFIG = load_config()
WHITELIST = set(CONFIG["whitelist"])

# =========================
# CYBER KILL CHAIN DEFINITION
# =========================
KILL_CHAIN = [
    "Reconnaissance",
    "Weaponization",
    "Delivery",
    "Exploitation",
    "Installation",
    "Command & Control",
    "Actions on Objectives",
]

# attack name -> (kill chain stage, severity)
ATTACK_MAPPING = {
    "Port Scan":                    ("Reconnaissance", "Low"),
    "Host Sweep":                   ("Reconnaissance", "Low"),
    "DNS Enumeration":              ("Reconnaissance", "Low"),
    "Weaponized Payload Indicator": ("Weaponization", "Medium"),
    "Malicious File Delivery":      ("Delivery", "Medium"),
    "Phishing Attachment":          ("Delivery", "Medium"),
    "Brute Force":                  ("Exploitation", "Medium"),
    "Web Exploit Attempt":          ("Exploitation", "High"),
    "Persistence/Backdoor Attempt": ("Installation", "High"),
    "Reverse Shell":                ("Command & Control", "High"),
    "C2 Beaconing":                 ("Command & Control", "High"),
    "DNS Tunneling":                ("Command & Control", "High"),
    "Data Exfiltration":            ("Actions on Objectives", "Critical"),
    "Sensitive Data Leak":          ("Actions on Objectives", "Critical"),
}

SUSPICIOUS_PORTS = {4444, 5555, 1337, 9001, 6667}
BRUTE_PORTS = {21, 22, 23, 3389, 5900}
WEB_PORTS = {80, 8000, 8080, 8888}

# =========================
# SIGNATURES (payload inspection)
# =========================
I = re.IGNORECASE
RE_WEAPONIZED = re.compile(
    rb"(\x90{16,}|vbaProject\.bin|AutoOpen|Auto_Open|Document_Open|/OpenAction.{0,200}/JavaScript)", I | re.S)
RE_EXE_DOWNLOAD = re.compile(
    rb"GET\s+\S+\.(exe|dll|ps1|vbs|scr|bat|jar|hta|msi)(\?\S*)?\s+HTTP", I)
RE_ATTACHMENT = re.compile(
    rb"filename=\"?[^\"\s;]+\.(exe|scr|js|vbs|bat|hta|iso|docm|xlsm|jar)\b", I)
RE_WEB_EXPLOIT = re.compile(
    rb"(union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d+\)|\.\./\.\./|<script|\$\{jndi:|\(\)\s*\{\s*:;\s*\})", I)
RE_PERSISTENCE = re.compile(
    rb"(schtasks\s+/create|reg\s+add\s+\S*\\Run|crontab\s+-|powershell\S*\s+.*-enc|certutil.*-urlcache|"
    rb"(wget|curl)\s+\S+.*\|\s*(sh|bash)|authorized_keys|/etc/rc\.local|c99\.php|cmd\.php|b374k)", I)
RE_SHELL = re.compile(
    rb"(bash\s+-i\s+>&|/bin/(ba)?sh\s+-i|nc(at)?\s+.*-e\s+/bin|Microsoft Windows \[Version)", I)
RE_SENSITIVE = re.compile(
    rb"(-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----|root:x:0:0:|Administrator:500:)", I)

# =========================
# GLOBAL STATE
# =========================
app = Flask(__name__)

state_lock = threading.RLock()
sniffer = None
running = False
replay_mode = False          # True while replaying a pcap (uses packet timestamps)
packet_count = 0
last_purge = 0.0
show_normal = False                    # also stream non-attack traffic to the dashboard
normal_seen = {}                       # (src, dst, proto, port) -> last time shown (de-duplication)

attack_counts = defaultdict(int)       # stage -> alerts
stages_seen = defaultdict(set)         # src ip -> kill chain stages observed
stage_last_seen = {}                   # src ip -> last time a stage was recorded
last_alert = {}                        # (src, attack) -> timestamp
alerts = deque(maxlen=5000)            # alert history (in memory)

subscribers = []                       # one queue per connected browser
sub_lock = threading.Lock()
log_lock = threading.Lock()

STAGE_TTL = 3600  # forget a source's kill chain progress after 1 hour of silence


def make_tracker():
    # maxlen protects memory (and CPU) during floods
    return defaultdict(lambda: deque(maxlen=2000))


scan_tracker = make_tracker()
sweep_tracker = make_tracker()
dns_tracker = make_tracker()
dnstun_tracker = make_tracker()
brute_tracker = make_tracker()
shell_tracker = make_tracker()
beacon_tracker = make_tracker()
udp_exfil_tracker = make_tracker()
ALL_TRACKERS = [scan_tracker, sweep_tracker, dns_tracker, dnstun_tracker, brute_tracker,
                shell_tracker, beacon_tracker, udp_exfil_tracker]

# volume tracker keeps a running total so each packet costs O(1)
volume_tracker = {}   # src -> {"dq": deque[(ts, size)], "total": int}


def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))  # no packet is actually sent
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


LOCAL_IP = get_local_ip()


# =========================
# HELPERS
# =========================
def get_interfaces():
    """Interface names in the form scapy accepts (psutil names do not match on Windows)."""
    try:
        if os.name == "nt":
            names = [i.name for i in conf.ifaces.values() if getattr(i, "name", None)]
            if names:
                return names
        return get_if_list()
    except Exception:
        return list(psutil.net_if_addrs().keys())


def push(tracker, key, ts, window, value=1):
    """Add an event to a sliding window and drop expired ones."""
    dq = tracker[key]
    dq.append((ts, value))
    while dq and ts - dq[0][0] > window:
        dq.popleft()
    return dq


def distinct(dq):
    return len({v for _, v in dq})


def push_volume(src, ts, window, size):
    entry = volume_tracker.get(src)
    if entry is None:
        entry = volume_tracker[src] = {"dq": deque(), "total": 0}
    entry["dq"].append((ts, size))
    entry["total"] += size
    while entry["dq"] and ts - entry["dq"][0][0] > window:
        _, old = entry["dq"].popleft()
        entry["total"] -= old
    return entry["total"]


@lru_cache(maxsize=8192)
def ip_info(ip):
    """(is_public, is_noise). Noise = multicast / broadcast / unspecified addresses."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return (False, True)
    noise = a.is_multicast or a.is_unspecified or ip == "255.255.255.255"
    return (not a.is_private, noise)


def is_public(ip):
    return ip_info(ip)[0]


def purge(now):
    """Free memory: stale tracker entries, old cooldowns and old kill chain progress."""
    for tracker in ALL_TRACKERS:
        for k in [k for k, dq in tracker.items() if not dq or now - dq[-1][0] > 600]:
            del tracker[k]
    for k in [k for k, e in volume_tracker.items() if not e["dq"] or now - e["dq"][-1][0] > 600]:
        del volume_tracker[k]
    for k in [k for k, t in last_alert.items() if now - t > 120]:
        del last_alert[k]
    for src in [s for s, t in stage_last_seen.items() if now - t > STAGE_TTL]:
        stage_last_seen.pop(src, None)
        stages_seen.pop(src, None)
    for k in [k for k, t in normal_seen.items() if now - t > 30]:
        del normal_seen[k]


# =========================
# DETECTION LOGIC (all 7 stages)
# =========================
def analyze(pkt, now):
    """Return list of (attack_name, target) found in this packet."""
    found = []
    src, dst = pkt[IP].src, pkt[IP].dst
    tcp = pkt[TCP] if TCP in pkt else None
    udp = pkt[UDP] if UDP in pkt else None
    payload = bytes(pkt[Raw].load) if Raw in pkt else b""
    dport = tcp.dport if tcp else (udp.dport if udp else 0)
    target = f"{dst}:{dport}" if dport else dst
    syn = tcp is not None and (int(tcp.flags) & 0x12) == 0x02

    # When enabled, this machine's own traffic is only checked for outbound-style stages (C2, exfiltration)
    outbound_only = CONFIG["ignore_local_source"] and src == LOCAL_IP

    # ---------- 1. RECONNAISSANCE ----------
    if not outbound_only:
        if syn:
            dq = push(scan_tracker, src, now, 10, tcp.dport)
            if distinct(dq) > CONFIG["port_scan_ports"]:
                found.append(("Port Scan", dst))

        if ICMP in pkt and pkt[ICMP].type == 8:
            dq = push(sweep_tracker, src, now, 10, dst)
            if distinct(dq) > CONFIG["host_sweep_hosts"]:
                found.append(("Host Sweep", "multiple hosts"))

        if udp and udp.dport == 53 and DNSQR in pkt:
            if len(push(dns_tracker, src, now, 10)) > CONFIG["dns_enum_queries"]:
                found.append(("DNS Enumeration", dst))

    # ---------- 2. WEAPONIZATION (artifacts in transit) ----------
    if not outbound_only and payload and RE_WEAPONIZED.search(payload):
        found.append(("Weaponized Payload Indicator", target))

    # ---------- 3. DELIVERY ----------
    if not outbound_only and tcp and payload:
        if RE_EXE_DOWNLOAD.search(payload) or (tcp.sport in WEB_PORTS and payload[:2] == b"MZ"):
            found.append(("Malicious File Delivery", target))
        if tcp.dport in (25, 587) and RE_ATTACHMENT.search(payload):
            found.append(("Phishing Attachment", target))

    # ---------- 4. EXPLOITATION ----------
    if not outbound_only:
        if syn and tcp.dport in BRUTE_PORTS:
            if len(push(brute_tracker, (src, tcp.dport), now, 30)) > CONFIG["brute_attempts"]:
                found.append(("Brute Force", target))
        if tcp and tcp.dport in WEB_PORTS and payload and RE_WEB_EXPLOIT.search(payload):
            found.append(("Web Exploit Attempt", target))

    # ---------- 5. INSTALLATION ----------
    if not outbound_only and payload and RE_PERSISTENCE.search(payload):
        found.append(("Persistence/Backdoor Attempt", target))

    # ---------- 6. COMMAND & CONTROL ----------
    if udp and udp.dport == 53 and DNSQR in pkt:
        qname = pkt[DNSQR].qname
        # DNS tunneling: many unusually long query names
        if len(qname) > CONFIG["dns_tunnel_len"] and \
                len(push(dnstun_tracker, src, now, 60)) >= CONFIG["dns_tunnel_count"]:
            found.append(("DNS Tunneling", dst))

    if syn and tcp.dport in SUSPICIOUS_PORTS:
        if len(push(shell_tracker, src, now, 60)) > CONFIG["shell_attempts"]:
            found.append(("Reverse Shell", target))
    if payload and RE_SHELL.search(payload):
        found.append(("Reverse Shell", target))

    if syn:  # beaconing = new connections at very regular intervals
        dq = push(beacon_tracker, (src, dst, tcp.dport), now, 600)
        if len(dq) >= CONFIG["beacon_min_events"]:
            times = [t for t, _ in dq]
            gaps = [b - a for a, b in zip(times, times[1:])]
            mean = statistics.mean(gaps)
            if mean >= 3 and statistics.pstdev(gaps) / mean < CONFIG["beacon_max_jitter"]:
                found.append(("C2 Beaconing", target))

    # ---------- 7. ACTIONS ON OBJECTIVES ----------
    if src == LOCAL_IP and is_public(dst):
        if udp and len(pkt) > 1400 and udp.dport != 443:
            if len(push(udp_exfil_tracker, src, now, 10)) > 20:
                found.append(("Data Exfiltration", target))
        total = push_volume(src, now, CONFIG["exfil_window"], len(pkt))
        if total > CONFIG["exfil_bytes"]:
            found.append(("Data Exfiltration", target))
    if payload and RE_SENSITIVE.search(payload):
        found.append(("Sensitive Data Leak", target))

    return found


def process(pkt, now):
    """Apply cooldown + multi-stage correlation. Returns rows to log."""
    src = pkt[IP].src
    rows = []
    hits = analyze(pkt, now)
    for attack, target in hits:
        if now - last_alert.get((src, attack), 0) < CONFIG["alert_cooldown"]:
            continue
        last_alert[(src, attack)] = now
        stage, severity = ATTACK_MAPPING[attack]
        rows.append((src, target, attack, stage, severity))

        new_stage = stage not in stages_seen[src]
        stages_seen[src].add(stage)
        stage_last_seen[src] = now
        if new_stage and len(stages_seen[src]) >= 3:
            rows.append((src, "-", f"Multi-Stage Attack ({len(stages_seen[src])}/7 stages)",
                         "Kill Chain Correlation", "Critical"))
    return rows, bool(hits)


def describe_flow(pkt):
    """Short protocol label + destination port for the 'normal traffic' rows."""
    if TCP in pkt:
        return "TCP", pkt[TCP].dport
    if UDP in pkt:
        u = pkt[UDP]
        return ("DNS" if 53 in (u.sport, u.dport) else "UDP"), u.dport
    if ICMP in pkt:
        return "ICMP", 0
    return "IP", 0


def maybe_emit_normal(src, dst, proto, dport, now):
    """Show a normal-traffic row, at most once per flow every 2 s so the table stays readable."""
    key = (src, dst, proto, dport)
    with state_lock:
        if now - normal_seen.get(key, 0) < 2:
            return
        if len(normal_seen) > 20000:
            normal_seen.clear()
        normal_seen[key] = now
    emit_normal(src, f"{dst}:{dport}" if dport else dst, proto)


def detect_attack(packet):
    """Scapy callback. Runs in the sniffer thread, so it must never raise."""
    global packet_count, last_purge
    try:
        if not running:
            return
        now = float(packet.time) if replay_mode else time.time()

        if IP not in packet:
            if IPv6 in packet:  # IPv6 is not analysed for attacks, but is counted and can be shown as normal
                v6 = packet[IPv6]
                with state_lock:
                    packet_count += 1
                if show_normal and not v6.dst.startswith("ff"):
                    proto, dport = describe_flow(packet)
                    maybe_emit_normal(v6.src, v6.dst, proto, dport, now)
            return

        ip = packet[IP]
        if ip.src in WHITELIST or ip.dst in WHITELIST or ip_info(ip.dst)[1]:
            return

        with state_lock:
            packet_count += 1
            rows, matched = process(packet, now)
            if now - last_purge > 60:
                purge(now)
                last_purge = now

        for row in rows:
            emit(row)

        if show_normal and not matched:
            proto, dport = describe_flow(packet)
            maybe_emit_normal(ip.src, ip.dst, proto, dport, now)
    except Exception:
        traceback.print_exc()


# =========================
# ALERT OUTPUT (memory, file log, live browsers)
# =========================
def emit(row):
    src, target, attack, stage, severity = row
    alert = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "src": src,
        "target": target,
        "attack": attack,
        "stage": stage,
        "severity": severity,
    }
    with state_lock:
        alerts.append(alert)
        if stage in KILL_CHAIN:
            attack_counts[stage] += 1

    try:  # persistent evidence for your report
        with log_lock, open(ALERT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps({**alert, "date": datetime.now().strftime("%Y-%m-%d")}) + "\n")
    except Exception:
        pass

    with sub_lock:
        for q in subscribers:
            try:
                q.put_nowait(alert)
            except queue.Full:
                pass  # a stuck browser must not grow memory


def emit_normal(src, target, proto):
    """Normal traffic goes to the live view only: not stored, not logged, not counted as an alert."""
    row = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "src": src,
        "target": target,
        "attack": f"Normal {proto} traffic",
        "stage": "Normal",
        "severity": "Normal",
        "normal": True,
    }
    with sub_lock:
        for q in subscribers:
            try:
                q.put_nowait(row)
            except queue.Full:
                pass


def reset_state():
    global packet_count, last_purge
    with state_lock:
        alerts.clear()
        attack_counts.clear()
        stages_seen.clear()
        stage_last_seen.clear()
        last_alert.clear()
        for t in ALL_TRACKERS:
            t.clear()
        volume_tracker.clear()
        normal_seen.clear()
        packet_count = 0
        last_purge = 0.0


# =========================
# CAPTURE CONTROL
# =========================
def start_capture(iface):
    global sniffer, running, replay_mode
    with state_lock:
        if running:
            return True, None
        replay_mode = False
        try:
            s = AsyncSniffer(iface=iface or None, prn=detect_attack, store=False)
            s.start()
            time.sleep(0.6)  # give scapy a moment to open the interface / fail
            exc = getattr(s, "exception", None)
            thread = getattr(s, "thread", None)
            if exc or (thread is not None and not thread.is_alive() and not getattr(s, "running", False)):
                raise RuntimeError(str(exc) if exc else "capture thread stopped immediately")
        except Exception as e:
            return False, (f"{e}. Run as Administrator/root and make sure Npcap (Windows) "
                           f"or libpcap (Linux) is installed.")
        sniffer = s
        running = True
        return True, None


def stop_capture():
    global sniffer, running
    with state_lock:
        running = False
        s, sniffer = sniffer, None
    try:
        if s is not None:
            s.stop(join=False)
    except Exception:
        pass


def replay_pcap(path):
    """Offline mode: run a saved capture through the same detection logic."""
    global running, replay_mode
    with state_lock:
        replay_mode = True
        running = True
    print(f"[replay] reading {path} ...")
    try:
        sniff(offline=path, prn=detect_attack, store=False)
    except Exception as e:
        print(f"[replay] failed: {e}")
    finally:
        with state_lock:
            running = False
        print("[replay] finished")


# =========================
# ROUTES
# =========================
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/interfaces")
def api_interfaces():
    return jsonify(get_interfaces())


@app.route("/api/start", methods=["POST"])
def api_start():
    data = request.get_json(silent=True) or {}
    ok, err = start_capture(data.get("iface"))
    return jsonify(ok=ok, error=err)


@app.route("/api/stop", methods=["POST"])
def api_stop():
    stop_capture()
    return jsonify(ok=True)


@app.route("/api/clear", methods=["POST"])
def api_clear():
    reset_state()
    return jsonify(ok=True)


@app.route("/api/alerts")
def api_alerts():
    with state_lock:
        return jsonify(list(alerts))


@app.route("/api/stats")
def api_stats():
    with state_lock:
        counts = {s: attack_counts[s] for s in KILL_CHAIN}
        packets = packet_count
        is_running = running
    return jsonify(counts=counts, packets=packets, running=is_running,
                   cpu=psutil.cpu_percent(), local_ip=LOCAL_IP)


@app.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    global show_normal
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        show_normal = bool(data.get("show_normal", show_normal))
    return jsonify(show_normal=show_normal)


@app.route("/events")  # Server-Sent Events: live alerts
def events():
    def stream():
        q = queue.Queue(maxsize=1000)
        with sub_lock:
            subscribers.append(q)
        try:
            yield "retry: 3000\n\n"
            while True:
                try:
                    alert = q.get(timeout=15)
                    yield f"data: {json.dumps(alert)}\n\n"
                except queue.Empty:
                    yield ": ping\n\n"  # keep-alive, also lets us notice closed connections
        finally:
            with sub_lock:
                if q in subscribers:
                    subscribers.remove(q)

    return Response(stream(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# =========================
# MAIN
# =========================
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SWASTIK Kill Chain IDS")
    parser.add_argument("--pcap", help="replay a .pcap file instead of waiting for live capture")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--normal", action="store_true", help="also show normal traffic from the start")
    parser.add_argument("--local-ip", help="override the detected local IP (useful for pcap replay)")
    args = parser.parse_args()

    if args.local_ip:
        LOCAL_IP = args.local_ip
    if args.normal:
        show_normal = True

    if args.pcap:
        threading.Thread(target=replay_pcap, args=(args.pcap,), daemon=True).start()

    print(f"Dashboard: http://localhost:{args.port}   (local IP {LOCAL_IP})")
    # 127.0.0.1 keeps the dashboard private to this machine
    app.run(host="127.0.0.1", port=args.port, threaded=True, debug=False, use_reloader=False)
