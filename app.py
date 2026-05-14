from flask import Flask, render_template, request, redirect, session, jsonify, send_file
import os, sqlite3
import uuid
from io import BytesIO
from html import escape
from werkzeug.utils import secure_filename
from analyzer import *

app = Flask(__name__)
app.secret_key = "secret123"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "database.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
REPORT_PATH = os.path.join(BASE_DIR, "report.pdf")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

live_logs = {}
last_results = {}
PCAP_HEADERS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}


def default_data():
    return {
        "ips": [],
        "ip_count": 0,
        "dns": [],
        "indicator_count": 0,
        "http": 0,
        "alerts": [],
        "risk": 0,
        "level": "LOW",
        "files": [],
    }


def normalize_result(data):
    result = default_data()
    result.update(data or {})

    result["ips"] = list(result.get("ips", []))
    result["dns"] = list(result.get("dns", []))
    result["alerts"] = list(result.get("alerts", []))
    result["files"] = list(result.get("files", []))
    result["ip_count"] = result.get("ip_count") or len(dict.fromkeys(result["ips"]))
    result["indicator_count"] = result.get("indicator_count") or len(dict.fromkeys(result["dns"]))
    result["risk"] = min(max(int(result.get("risk", 0) or 0), 0), 100)
    result["level"] = result.get("level") or classify_risk(result["risk"])

    return result


def require_login():
    if "user" not in session:
        return False

    if "log_key" not in session:
        session["log_key"] = uuid.uuid4().hex
        live_logs[session["log_key"]] = []
        last_results[session["log_key"]] = normalize_result(session.pop("last_result", default_data()))

    return True


def looks_like_pcap(file_path):
    try:
        with open(file_path, "rb") as file_obj:
            return file_obj.read(4) in PCAP_HEADERS
    except OSError:
        return False


def build_upload_path(filename):
    base, ext = os.path.splitext(filename)
    candidate = os.path.join(UPLOAD_FOLDER, filename)
    counter = 1

    while os.path.exists(candidate):
        candidate = os.path.join(UPLOAD_FOLDER, f"{base}_{counter}{ext}")
        counter += 1

    return candidate


def get_live_logs():
    log_key = session.get("log_key")
    if not log_key:
        return []
    return live_logs.setdefault(log_key, [])


def add_live_log(message):
    log_key = session.get("log_key")
    if not log_key:
        return

    logs = live_logs.setdefault(log_key, [])
    logs.append(message)

    if len(logs) > 20:
        del logs[:-20]


def get_last_result():
    log_key = session.get("log_key")
    if not log_key:
        return default_data()
    return normalize_result(last_results.get(log_key, default_data()))


def set_last_result(result):
    log_key = session.get("log_key")
    if log_key:
        last_results[log_key] = normalize_result(result)


def merge_scan_result(result, scan):
    result["ips"] += scan.get("ips", [])
    result["dns"] += scan.get("urls", []) + scan.get("indicators", [])
    result["alerts"] += scan.get("alerts", [])
    result["risk"] += scan.get("risk", 0)


def generate_pdf_report(result):
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, title="MAAD Analysis Report")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("MAAD Malware Analysis Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"Risk Score: {result['risk']}", styles["Normal"]),
        Paragraph(f"Risk Level: {escape(result['level'])}", styles["Normal"]),
        Paragraph(f"Analyzed Files: {escape(', '.join(result['files']) if result['files'] else 'None')}", styles["Normal"]),
        Paragraph(f"HTTP Events: {result['http']}", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("Alerts", styles["Heading2"]),
    ]

    for alert in result["alerts"] or ["No alerts recorded."]:
        story.append(Paragraph(f"- {escape(str(alert))}", styles["Normal"]))

    story += [Spacer(1, 12), Paragraph("Detected IPs", styles["Heading2"])]
    for ip in result["ips"] or ["No IP indicators recorded."]:
        story.append(Paragraph(f"- {escape(str(ip))}", styles["Normal"]))

    story += [Spacer(1, 12), Paragraph("Detected URLs and Indicators", styles["Heading2"])]
    for item in result["dns"] or ["No URL or indicator entries recorded."]:
        story.append(Paragraph(f"- {escape(str(item))}", styles["Normal"]))

    doc.build(story)
    buffer.seek(0)
    return buffer

# ---------- LOGIN ----------
@app.route("/login", methods=["GET","POST"])
def login():
    orphan_log_key = session.get("log_key") if "user" not in session else None
    if orphan_log_key:
        live_logs.pop(orphan_log_key, None)
        last_results.pop(orphan_log_key, None)
        session.pop("log_key", None)
        session.pop("last_result", None)

    if require_login():
        return redirect("/dashboard")

    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")

        if not u or not p:
            return render_template("login.html", error="Username and password are required.")

        db = None
        try:
            db = sqlite3.connect(DATABASE_PATH)
            cur = db.cursor()
            cur.execute("SELECT id, username FROM users WHERE username=? AND password=?", (u, p))
            user = cur.fetchone()
        except sqlite3.Error:
            return render_template("login.html", error="Login service is unavailable.")
        finally:
            if db is not None:
                db.close()

        if user:
            old_log_key = session.get("log_key")
            if old_log_key:
                live_logs.pop(old_log_key, None)
                last_results.pop(old_log_key, None)
            session.clear()
            session["user"] = u
            session["log_key"] = uuid.uuid4().hex
            live_logs[session["log_key"]] = []
            last_results[session["log_key"]] = default_data()
            return redirect("/dashboard")

        return render_template("login.html", error="Invalid username or password.")

    return render_template("login.html", error=None)


@app.route("/logout")
def logout():
    live_logs.pop(session.get("log_key"), None)
    last_results.pop(session.get("log_key"), None)
    session.clear()
    return redirect("/login")


# ---------- DASHBOARD ----------
@app.route("/")
@app.route("/dashboard")
def dashboard():
    if not require_login():
        return redirect("/login")

    return render_template("dashboard.html", data=get_last_result())


# ---------- ANALYSIS ----------
@app.route("/analyze", methods=["POST"])
def analyze():
    if not require_login():
        return redirect("/login")

    files = request.files.getlist("file")
    valid_extensions = (".pcap", ".pcapng", ".apk", ".csv", ".txt")

    result = default_data()

    for file in files:
        if file.filename == "":
            continue

        filename = os.path.basename(file.filename)
        stored_name = secure_filename(filename) or f"upload_{uuid.uuid4().hex}"
        lower_name = filename.lower()
        path = None

        if not lower_name.endswith(valid_extensions):
            result["alerts"].append(f"Unsupported file skipped: {filename}")
            add_live_log(f"Skipped unsupported file: {filename}")
            continue

        try:
            path = build_upload_path(stored_name)
            file.save(path)

            add_live_log(f"Analyzing {filename}")
            scan = scan_file_indicators(path, filename)
            merge_scan_result(result, scan)

            if lower_name.endswith((".pcap", ".pcapng")):
                if not looks_like_pcap(path):
                    raise ValueError("Invalid PCAP/PCAPNG file")

                r = analyze_pcap(path)
                result["ips"] += r["ips"]
                result["dns"] += r["dns"]
                result["http"] += r["http"]
                result["alerts"] += r["alerts"]
                result["risk"] += r["risk"]

            elif lower_name.endswith(".apk"):
                a = analyze_apk(path)
                s = extract_strings(path)

                entropy = calculate_entropy(path)
                keywords = detect_keywords(str(s["urls"]) + " " + str(s.get("indicators", [])))

                result["ips"] += s.get("ips", [])
                result["dns"] += a["dangerous"] + s["urls"] + s.get("indicators", []) + keywords
                result["alerts"] += s.get("alerts", [])

                risk = a["risk"] + s.get("risk", 0)
                if entropy > 7: risk += 10
                if keywords: risk += 5
                if "mod" in filename.lower(): risk += 10

                result["risk"] += risk

                if risk > 5:
                    result["alerts"].append("Malware Detected")

            elif lower_name.endswith(".csv"):
                p = analyze_procmon(path)
                result["dns"] += p["proc"]
                result["risk"] += p["risk"]
                if p["risk"] > 0:
                    result["alerts"].append(f"Executable activity found in {filename}")

            elif lower_name.endswith(".txt"):
                r = analyze_registry(path)
                result["dns"] += r["registry"]
                result["risk"] += r["risk"]
                if r["risk"] > 0:
                    result["alerts"].append(f"Persistence indicators found in {filename}")

            result["files"].append(filename)
        except Exception:
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
            result["alerts"].append(f"Failed to analyze: {filename}")
            add_live_log(f"Analysis failed for {filename}")

    if len(result["ips"]) > 3:
        result["alerts"].append("Suspicious Connections")

    result["risk"] = min(result["risk"], 100)
    result["level"] = classify_risk(result["risk"])
    result["ip_count"] = len(dict.fromkeys(result["ips"]))
    result["indicator_count"] = len(dict.fromkeys(result["dns"]))
    result["ips"] = list(dict.fromkeys(result["ips"]))[:10]
    result["dns"] = list(dict.fromkeys(result["dns"]))[:12]
    result["alerts"] = list(dict.fromkeys(result["alerts"]))

    if not result["files"] and not result["alerts"]:
        result["alerts"] = ["No files were selected."]
        add_live_log("Analyze requested with no files attached")
    elif not result["alerts"]:
        result["alerts"] = ["No active alerts."]

    set_last_result(result)

    return render_template("dashboard.html", data=result)




# ---------- NO CACHE ----------
@app.after_request
def no_cache(response):
    response.headers["Cache-Control"] = "no-store"
    return response


# ---------- LOG API ----------
@app.route("/logs")
def logs():
    if not require_login():
        return redirect("/login")

    return jsonify(get_live_logs())


# ---------- OTHER PAGES ----------
@app.route("/threats")
def threats():
    if not require_login():
        return redirect("/login")

    return render_template("threats.html")


@app.route("/logs_page")
def logs_page():
    if not require_login():
        return redirect("/login")

    return render_template("logs.html")


@app.route("/reports")
def reports():
    if not require_login():
        return redirect("/login")

    return render_template("reports.html", data=get_last_result(), report_available=True)


@app.route("/report.pdf")
def report():
    if not require_login():
        return redirect("/login")

    report_buffer = generate_pdf_report(get_last_result())
    return send_file(
        report_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="MAAD_Analysis_Report.pdf",
    )


if __name__ == "__main__":
    app.run(debug=True)
