import base64
import binascii
import ipaddress
import re, hashlib, math

MALWARE_KEYWORDS = [
    "malware", "trojan", "ransomware", "keylogger", "payload", "exploit",
    "stealer", "backdoor", "botnet", "worm", "dropper", "spyware",
]

RANSOMWARE_INDICATORS = [
    "encrypt", "encrypted", "decrypt", "ransom", "bitcoin", "monero",
    "wallet", "restore files", "your files", "locked", ".locked",
    "readme_decrypt", "recover files",
]

TROJAN_INDICATORS = [
    "remote access", "rat", "c2", "command and control", "dropper",
    "loader", "inject", "process hollowing", "credential", "persistence",
]

SPYWARE_INDICATORS = [
    "keylogger", "clipboard", "screenshot", "record_audio", "read_sms",
    "read_contacts", "stealer", "exfiltrate", "browser history",
]

SUSPICIOUS_PERMISSIONS = [
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "RECORD_AUDIO",
    "CAMERA", "READ_CALL_LOG", "WRITE_SETTINGS", "SYSTEM_ALERT_WINDOW",
    "BIND_ACCESSIBILITY_SERVICE", "REQUEST_INSTALL_PACKAGES",
]

DANGEROUS_STRINGS = [
    "powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32",
    "regsvr32", "certutil", "base64", "downloadstring", "invoke-webrequest",
    "invoke-expression", "iex", "-enc", "-encodedcommand", "/bin/sh",
    "chmod 777", "nc.exe", "netcat",
]

SUSPICIOUS_EXECUTABLES = [
    "svchost.exe", "lsass.exe", "payload.exe", "stealer.exe", "keylogger.exe",
    "ransomware.exe", "trojan.exe", "dropper.exe", "miner.exe", "powershell.exe",
    "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe",
]

REGISTRY_PERSISTENCE = [
    "currentversion\\run", "currentversion\\runonce", "startup", "winlogon",
    "shell\\open\\command", "services\\", "scheduled tasks", "userinit",
]

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|ru|cn|top|xyz|site|online|pw|io|co)\b", re.IGNORECASE)
EXECUTABLE_RE = re.compile(r"\b[\w.-]+\.(?:exe|dll|bat|cmd|ps1|vbs|scr|apk|jar)\b", re.IGNORECASE)
REGISTRY_KEY_RE = re.compile(r"\b(?:HKCU|HKLM|HKCR|HKU|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\\[^\r\n,;]+", re.IGNORECASE)
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{28,}={0,2}(?![A-Za-z0-9+/=])")
OBFUSCATED_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}|(?:%[0-9a-fA-F]{2}){4,}|[A-Za-z0-9+/]{120,}={0,2}")

SUSPICIOUS_TLDS = (".ru", ".cn", ".top", ".xyz", ".pw", ".site", ".online")
URL_RISK_TERMS = ("login", "verify", "update", "secure", "account", "bank", "download", "payload")

RISK_WEIGHTS = {
    "suspicious_url": 8,
    "url": 4,
    "public_ip": 5,
    "domain": 2,
    "malware_keyword": 7,
    "ransomware": 12,
    "trojan": 10,
    "spyware": 10,
    "dangerous_permission": 8,
    "dangerous_command": 7,
    "powershell": 12,
    "suspicious_executable": 6,
    "registry_persistence": 10,
    "obfuscated_string": 10,
    "base64_payload": 12,
    "pcap_alert": 6,
    "traffic_spike": 10,
}


def _unique(items, limit=20):
    return list(dict.fromkeys([item for item in items if item]))[:limit]


def classify_risk(score):
    if score >= 85:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def _risk_add(factors, name, items, weight, limit=None):
    clean_items = _unique(items, limit or 50)
    if clean_items:
        factors[name] = {"count": len(clean_items), "weight": weight, "items": clean_items}
    return len(clean_items) * weight


def _is_public_ip(ip):
    try:
        parsed = ipaddress.ip_address(ip)
        return not (parsed.is_private or parsed.is_loopback or parsed.is_multicast or parsed.is_reserved)
    except ValueError:
        return False


def _suspicious_urls(urls):
    suspicious = []
    for url in urls:
        lower_url = url.lower()
        host = lower_url.split("//", 1)[-1].split("/", 1)[0].split("@")[-1].split(":")[0]
        has_ip_host = bool(IP_RE.fullmatch(host))
        has_suspicious_tld = host.endswith(SUSPICIOUS_TLDS)
        has_risk_term = any(term in lower_url for term in URL_RISK_TERMS)
        has_executable_download = lower_url.endswith((".exe", ".dll", ".ps1", ".apk", ".scr", ".bat"))
        if has_ip_host or has_suspicious_tld or has_risk_term or has_executable_download or "@" in lower_url:
            suspicious.append(url)
    return _unique(suspicious, 15)


def _decoded_base64_payloads(text, limit=8):
    payloads = []
    for candidate in BASE64_RE.findall(text):
        if len(candidate) % 4:
            continue
        try:
            decoded = base64.b64decode(candidate, validate=True)
            decoded_text = decoded[:240].decode(errors="ignore").lower()
        except (binascii.Error, ValueError):
            continue
        if any(token in decoded_text for token in MALWARE_KEYWORDS + DANGEROUS_STRINGS + RANSOMWARE_INDICATORS):
            payloads.append(candidate[:90] + ("..." if len(candidate) > 90 else ""))
        if len(payloads) >= limit:
            break
    return payloads


def scan_text_indicators(text, source_name="file"):
    lower_text = text.lower()
    urls = _unique(URL_RE.findall(text), 15)
    ips = _unique(IP_RE.findall(text), 15)
    domains = _unique(DOMAIN_RE.findall(text), 15)
    suspicious_urls = _suspicious_urls(urls)
    public_ips = [ip for ip in ips if _is_public_ip(ip)]
    powershell_commands = _unique(
        [line.strip()[:180] for line in text.splitlines() if "powershell" in line.lower() or "invoke-" in line.lower()],
        8,
    )
    executable_refs = _unique(EXECUTABLE_RE.findall(text), 15)
    registry_keys = _unique(REGISTRY_KEY_RE.findall(text), 15)
    obfuscated_strings = _unique(OBFUSCATED_RE.findall(text), 8)
    base64_payloads = _decoded_base64_payloads(text)
    indicators = []
    alerts = []
    factors = {}
    risk = 0

    found_keywords = [k for k in MALWARE_KEYWORDS if k in lower_text]
    if found_keywords:
        indicators += found_keywords
        risk += _risk_add(factors, "malware_keywords", found_keywords, RISK_WEIGHTS["malware_keyword"])
        alerts.append(f"Malware keywords found in {source_name}: {', '.join(found_keywords[:5])}")

    ransomware_hits = [k for k in RANSOMWARE_INDICATORS if k in lower_text]
    if ransomware_hits:
        indicators += ransomware_hits
        risk += _risk_add(factors, "ransomware_indicators", ransomware_hits, RISK_WEIGHTS["ransomware"])
        alerts.append(f"Ransomware indicators found in {source_name}")

    trojan_hits = [k for k in TROJAN_INDICATORS if k in lower_text]
    if trojan_hits:
        indicators += trojan_hits
        risk += _risk_add(factors, "trojan_indicators", trojan_hits, RISK_WEIGHTS["trojan"])
        alerts.append(f"Trojan indicators found in {source_name}")

    spyware_hits = [k for k in SPYWARE_INDICATORS if k in lower_text]
    if spyware_hits:
        indicators += spyware_hits
        risk += _risk_add(factors, "spyware_indicators", spyware_hits, RISK_WEIGHTS["spyware"])
        alerts.append(f"Spyware indicators found in {source_name}")

    found_permissions = [p for p in SUSPICIOUS_PERMISSIONS if p.lower() in lower_text]
    if found_permissions:
        indicators += found_permissions
        risk += _risk_add(factors, "dangerous_android_permissions", found_permissions, RISK_WEIGHTS["dangerous_permission"])
        alerts.append(f"Suspicious permissions found in {source_name}")

    found_strings = [s for s in DANGEROUS_STRINGS if s in lower_text]
    if found_strings:
        indicators += found_strings
        risk += _risk_add(factors, "dangerous_commands", found_strings, RISK_WEIGHTS["dangerous_command"])
        alerts.append(f"Dangerous command strings found in {source_name}")

    found_execs = _unique([e for e in SUSPICIOUS_EXECUTABLES if e in lower_text] + executable_refs, 15)
    if found_execs:
        indicators += found_execs
        risk += _risk_add(factors, "executable_references", found_execs, RISK_WEIGHTS["suspicious_executable"])
        alerts.append(f"Suspicious executable names found in {source_name}")

    found_registry = _unique([r for r in REGISTRY_PERSISTENCE if r in lower_text] + registry_keys, 15)
    if found_registry:
        indicators += found_registry
        risk += _risk_add(factors, "registry_persistence", found_registry, RISK_WEIGHTS["registry_persistence"])
        alerts.append(f"Registry persistence indicators found in {source_name}")

    if urls:
        indicators += urls
        risk += _risk_add(factors, "urls", urls[:10], RISK_WEIGHTS["url"])
        alerts.append(f"Suspicious URLs found in {source_name}")

    if suspicious_urls:
        risk += _risk_add(factors, "suspicious_urls", suspicious_urls, RISK_WEIGHTS["suspicious_url"], 10)

    if ips:
        risk += _risk_add(factors, "public_ips", public_ips[:10], RISK_WEIGHTS["public_ip"])
        alerts.append(f"IP indicators found in {source_name}")

    if domains:
        indicators += domains
        risk += _risk_add(factors, "domains", domains[:10], RISK_WEIGHTS["domain"])

    if powershell_commands:
        indicators += powershell_commands
        risk += _risk_add(factors, "powershell_commands", powershell_commands, RISK_WEIGHTS["powershell"], 5)
        alerts.append(f"PowerShell activity found in {source_name}")

    if obfuscated_strings:
        indicators += obfuscated_strings
        risk += _risk_add(factors, "obfuscated_strings", obfuscated_strings, RISK_WEIGHTS["obfuscated_string"], 5)
        alerts.append(f"Obfuscated strings found in {source_name}")

    if base64_payloads:
        indicators += base64_payloads
        risk += _risk_add(factors, "base64_payloads", base64_payloads, RISK_WEIGHTS["base64_payload"], 5)
        alerts.append(f"Possible base64 encoded payloads found in {source_name}")

    return {
        "urls": urls,
        "ips": ips,
        "domains": domains,
        "indicators": _unique(indicators, 30),
        "alerts": _unique(alerts, 12),
        "risk": min(risk, 100),
        "level": classify_risk(risk),
        "risk_factors": factors,
        "evidence": {
            "suspicious_urls": suspicious_urls,
            "public_ips": _unique(public_ips, 15),
            "registry_keys": registry_keys,
            "executables": executable_refs,
            "powershell_commands": powershell_commands,
            "obfuscated_strings": obfuscated_strings,
            "base64_payloads": base64_payloads,
            "permissions": found_permissions,
            "ransomware": ransomware_hits,
            "trojan": trojan_hits,
            "spyware": spyware_hits,
        },
    }


def scan_file_indicators(file_path, source_name="file", max_bytes=2_000_000):
    try:
        with open(file_path, "rb") as f:
            data = f.read(max_bytes)
        text = data.decode(errors="ignore")
        return scan_text_indicators(text, source_name)
    except OSError:
        return {"urls": [], "ips": [], "domains": [], "indicators": [], "alerts": [], "risk": 0, "level": "LOW", "risk_factors": {}, "evidence": {}}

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
                    risk += RISK_WEIGHTS["suspicious_url"]
                if any(k in lower_d for k in MALWARE_KEYWORDS):
                    alerts.append(f"Malware-related DNS: {d}")
                    risk += RISK_WEIGHTS["malware_keyword"]
            except:
                pass

        if pkt.haslayer(TCP) and pkt[TCP].dport == 80:
            http += 1

    for ip, c in ip_count.items():
        if c > 100:
            alerts.append(f"DDoS from {ip}")
            risk += RISK_WEIGHTS["traffic_spike"]

    if http > 200:
        alerts.append("High Traffic Rate")
        risk += RISK_WEIGHTS["traffic_spike"]

    risk += len(alerts) * RISK_WEIGHTS["pcap_alert"]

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
        risk += len(found) * RISK_WEIGHTS["dangerous_permission"]

        return {"dangerous": found, "risk": min(risk, 100), "level": classify_risk(risk)}

    except:
        return {"dangerous": [], "risk": 0, "level": "LOW"}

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
            "level": indicators["level"],
            "risk_factors": indicators.get("risk_factors", {}),
            "evidence": indicators.get("evidence", {}),
        }
    except:
        return {"urls": [], "ips": [], "domains": [], "indicators": [], "alerts": [], "risk": 0, "level": "LOW", "risk_factors": {}, "evidence": {}}

# ---------- PROC CSV ----------
def analyze_procmon(file_path):
    risk = 0
    lines = []
    with open(file_path, "r", errors="ignore") as f:
        for line in f:
            lower_line = line.lower()
            if ".exe" in lower_line:
                lines.append(line.strip())
                risk += 2
            if any(name in lower_line for name in SUSPICIOUS_EXECUTABLES):
                risk += RISK_WEIGHTS["suspicious_executable"]
            if any(keyword in lower_line for keyword in MALWARE_KEYWORDS + DANGEROUS_STRINGS):
                risk += RISK_WEIGHTS["dangerous_command"]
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
                risk += RISK_WEIGHTS["registry_persistence"]
            if any(keyword in lower_line for keyword in MALWARE_KEYWORDS + DANGEROUS_STRINGS):
                risk += RISK_WEIGHTS["dangerous_command"]
    return {"registry": lines[:10], "risk": min(risk, 100)}
