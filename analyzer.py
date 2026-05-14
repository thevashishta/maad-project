import re, hashlib, math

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
    keywords = ["hack","spy","trojan","inject","keylogger"]
    return [k for k in keywords if k in text.lower()]

# ---------- PCAP ----------
def analyze_pcap(file_path):
    from scapy.all import rdpcap, IP, DNS, TCP

    packets = rdpcap(file_path)

    ip_count = {}
    dns = []
    http = 0
    alerts = []

    for pkt in packets:
        if pkt.haslayer(IP):
            src = pkt[IP].src
            ip_count[src] = ip_count.get(src, 0) + 1

        if pkt.haslayer(DNS):
            try:
                d = pkt[DNS].qd.qname.decode()
                dns.append(d)
                if "login" in d or "bank" in d:
                    alerts.append(f"Phishing: {d}")
            except:
                pass

        if pkt.haslayer(TCP) and pkt[TCP].dport == 80:
            http += 1

    for ip, c in ip_count.items():
        if c > 100:
            alerts.append(f"DDoS from {ip}")

    if http > 200:
        alerts.append("High Traffic Rate")

    risk = len(alerts) * 5

    return {
        "ips": list(ip_count.keys())[:10],
        "dns": dns[:10],
        "http": http,
        "alerts": alerts,
        "risk": risk
    }

# ---------- APK ----------
def analyze_apk(file_path):
    try:
        from androguard.misc import AnalyzeAPK

        a, d, dx = AnalyzeAPK(file_path)
        permissions = a.get_permissions()

        risk = 0
        dangerous = ["READ_SMS","SEND_SMS","RECORD_AUDIO"]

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
        urls = re.findall(r'http[s]?://\S+', text)
        return {"urls": list(set(urls))[:10]}
    except:
        return {"urls": []}

# ---------- PROC CSV ----------
def analyze_procmon(file_path):
    risk = 0
    lines = []
    with open(file_path, "r", errors="ignore") as f:
        for line in f:
            if ".exe" in line.lower():
                lines.append(line.strip())
                risk += 1
    return {"proc": lines[:10], "risk": risk}

# ---------- REGISTRY ----------
def analyze_registry(file_path):
    risk = 0
    lines = []
    with open(file_path, "r", errors="ignore") as f:
        for line in f:
            if "run" in line.lower():
                lines.append(line.strip())
                risk += 3
    return {"registry": lines[:10], "risk": risk}
