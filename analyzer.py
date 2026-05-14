import re, hashlib, math

MALWARE_KEYWORDS = [
    "malware", "trojan", "ransomware", "keylogger", "payload", "exploit",
    "stealer", "backdoor", "botnet", "worm", "dropper", "spyware",
]

SUSPICIOUS_PERMISSIONS = [
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "RECORD_AUDIO",
    "CAMERA", "READ_CALL_LOG", "WRITE_SETTINGS", "SYSTEM_ALERT_WINDOW",
    "BIND_ACCESSIBILITY_SERVICE", "REQUEST_INSTALL_PACKAGES",
]

DANGEROUS_STRINGS = [
    "powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32",
    "regsvr32", "certutil", "base64", "downloadstring", "invoke-webrequest",
    "/bin/sh", "chmod 777", "nc.exe", "netcat",
]

SUSPICIOUS_EXECUTABLES = [
    "svchost.exe", "lsass.exe", "payload.exe", "stealer.exe", "keylogger.exe",
    "ransomware.exe", "trojan.exe", "dropper.exe", "miner.exe",
]

REGISTRY_PERSISTENCE = [
    "currentversion\\run", "currentversion\\runonce", "startup", "winlogon",
    "shell\\open\\command", "services\\", "scheduled tasks", "userinit",
]

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def _unique(items, limit=20):
    return list(dict.fromkeys([item for item in items if item]))[:limit]


def classify_risk(score):
    if score >= 40:
        return "HIGH"
    if score >= 15:
        return "MEDIUM"
    return "LOW"


def scan_text_indicators(text, source_name="file"):
    lower_text = text.lower()
    urls = _unique(URL_RE.findall(text), 15)
    ips = _unique(IP_RE.findall(text), 15)
    indicators = []
    alerts = []
    risk = 0

    found_keywords = [k for k in MALWARE_KEYWORDS if k in lower_text]
    if found_keywords:
        indicators += found_keywords
        risk += len(found_keywords) * 6
        alerts.append(f"Malware keywords found in {source_name}: {', '.join(found_keywords[:5])}")

    found_permissions = [p for p in SUSPICIOUS_PERMISSIONS if p.lower() in lower_text]
    if found_permissions:
        indicators += found_permissions
        risk += len(found_permissions) * 5
        alerts.append(f"Suspicious permissions found in {source_name}")

    found_strings = [s for s in DANGEROUS_STRINGS if s in lower_text]
    if found_strings:
        indicators += found_strings
        risk += len(found_strings) * 4
        alerts.append(f"Dangerous command strings found in {source_name}")

    found_execs = [e for e in SUSPICIOUS_EXECUTABLES if e in lower_text]
    if found_execs:
        indicators += found_execs
        risk += len(found_execs) * 4
        alerts.append(f"Suspicious executable names found in {source_name}")

    found_registry = [r for r in REGISTRY_PERSISTENCE if r in lower_text]
    if found_registry:
        indicators += found_registry
        risk += len(found_registry) * 6
        alerts.append(f"Registry persistence indicators found in {source_name}")

    if urls:
        indicators += urls
        risk += min(len(urls), 10) * 3
        alerts.append(f"Suspicious URLs found in {source_name}")

    if ips:
        risk += min(len(ips), 10) * 2
        alerts.append(f"IP indicators found in {source_name}")

    return {
        "urls": urls,
        "ips": ips,
        "indicators": _unique(indicators, 30),
        "alerts": _unique(alerts, 12),
        "risk": min(risk, 100),
    }


def scan_file_indicators(file_path, source_name="file", max_bytes=2_000_000):
    try:
        with open(file_path, "rb") as f:
            data = f.read(max_bytes)
        text = data.decode(errors="ignore")
        return scan_text_indicators(text, source_name)
    except OSError:
        return {"urls": [], "ips": [], "indicators": [], "alerts": [], "risk": 0}

# ---------- HASH ----------
def get_file_hash(file_path):
    with open(file_path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()

# ---------- ENTROPY ----------
def calculate_entropy(file_path):
    with open(file_path, "rb") as f:
        data = f.read()

    if not data:
        return 0

    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1

    entropy = 0
    for f in freq.values():
        p = f / len(data)
        entropy -= p * math.log2(p)

    return entropy

# ---------- KEYWORDS ----------
def detect_keywords(text):
    return [k for k in MALWARE_KEYWORDS if k in text.lower()]

# ---------- PCAP ----------
def analyze_pcap(file_path):
    from scapy.all import rdpcap, IP, DNS, TCP

    packets = rdpcap(file_path)

    ip_count = {}
    dns = []
    http = 0
    alerts = []
    risk = 0

    for pkt in packets:
        if pkt.haslayer(IP):
            src = pkt[IP].src
            ip_count[src] = ip_count.get(src, 0) + 1
            dst = pkt[IP].dst
            ip_count[dst] = ip_count.get(dst, 0) + 1

        if pkt.haslayer(DNS):
            try:
                d = pkt[DNS].qd.qname.decode()
                dns.append(d)
                lower_d = d.lower()
                if "login" in lower_d or "bank" in lower_d or "verify" in lower_d:
                    alerts.append(f"Phishing: {d}")
                    risk += 8
                if any(k in lower_d for k in MALWARE_KEYWORDS):
                    alerts.append(f"Malware-related DNS: {d}")
                    risk += 10
            except:
                pass

        if pkt.haslayer(TCP) and pkt[TCP].dport == 80:
            http += 1

    for ip, c in ip_count.items():
        if c > 100:
            alerts.append(f"DDoS from {ip}")
            risk += 10

    if http > 200:
        alerts.append("High Traffic Rate")
        risk += 8

    risk += len(alerts) * 3

    return {
        "ips": list(ip_count.keys())[:10],
        "dns": dns[:10],
        "http": http,
        "alerts": alerts,
        "risk": min(risk, 100)
    }

# ---------- APK ----------
def analyze_apk(file_path):
    try:
        from androguard.misc import AnalyzeAPK

        a, d, dx = AnalyzeAPK(file_path)
        permissions = a.get_permissions()

        risk = 0
        dangerous = SUSPICIOUS_PERMISSIONS

        found = [p for p in permissions if any(x in p for x in dangerous)]
        risk += len(found)*5

        return {"dangerous": found, "risk": risk}

    except:
        return {"dangerous": [], "risk": 0}

# ---------- STRINGS ----------
def extract_strings(file_path):
    try:
        with open(file_path, "rb") as f:
            data = f.read()
        text = data.decode(errors="ignore")
        indicators = scan_text_indicators(text, "embedded strings")
        return {
            "urls": indicators["urls"],
            "ips": indicators["ips"],
            "indicators": indicators["indicators"],
            "alerts": indicators["alerts"],
            "risk": indicators["risk"],
        }
    except:
        return {"urls": [], "ips": [], "indicators": [], "alerts": [], "risk": 0}

# ---------- PROC CSV ----------
def analyze_procmon(file_path):
    risk = 0
    lines = []
    with open(file_path, "r", errors="ignore") as f:
        for line in f:
            lower_line = line.lower()
            if ".exe" in lower_line:
                lines.append(line.strip())
                risk += 1
            if any(name in lower_line for name in SUSPICIOUS_EXECUTABLES):
                risk += 5
            if any(keyword in lower_line for keyword in MALWARE_KEYWORDS + DANGEROUS_STRINGS):
                risk += 4
    return {"proc": lines[:10], "risk": min(risk, 100)}

# ---------- REGISTRY ----------
def analyze_registry(file_path):
    risk = 0
    lines = []
    with open(file_path, "r", errors="ignore") as f:
        for line in f:
            lower_line = line.lower()
            if any(keyword in lower_line for keyword in REGISTRY_PERSISTENCE):
                lines.append(line.strip())
                risk += 6
            if any(keyword in lower_line for keyword in MALWARE_KEYWORDS + DANGEROUS_STRINGS):
                risk += 4
    return {"registry": lines[:10], "risk": min(risk, 100)}
