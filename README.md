# 🛡️ MAAD – Malware Analysis and Detection Platform

![Python](https://img.shields.io/badge/Python-3.11-blue)
![Flask](https://img.shields.io/badge/Flask-Web%20Framework-black)  
![SQLite](https://img.shields.io/badge/Database-SQLite-green)
![License](https://img.shields.io/badge/License-MIT-orange)
![Status](https://img.shields.io/badge/Status-Active-success)

MAAD (Malware Analysis and Detection Platform) is a web-based cybersecurity application that performs lightweight malware analysis on uploaded files and presents the results through an interactive security dashboard.

The platform combines static analysis, network traffic inspection, risk scoring, report generation, and visualization into a single dashboard suitable for educational purposes and cybersecurity demonstrations.

---

# ✨ Features

- 🔐 Secure Login Authentication
- 📁 File Upload & Analysis
- 📊 Interactive Security Dashboard
- ⚠️ Dynamic Risk Scoring
- 📈 Live Threat Graphs
- 🌐 URL Detection
- 🌍 IP Address Detection
- 📦 APK Analysis
- 🛰️ PCAP / PCAPNG Analysis
- 📄 Dynamic PDF Report Generation
- 📑 Security Alerts
- 📊 Indicators of Compromise (IOC)
- ☁️ Cloud Deployment using Render

---

# 🏗️ System Architecture

```
                User
                  │
                  ▼
         Login Authentication
                  │
                  ▼
           Flask Application
                  │
      ┌───────────┼────────────┐
      ▼           ▼            ▼
 File Upload   Analyzer    Report Engine
      │           │            │
      ▼           ▼            ▼
 APK      PCAP      TXT      CSV
      │
      ▼
 Risk Engine
      │
      ▼
 Dashboard
      │
      ▼
 PDF Report
```

---

# ⚙️ Technology Stack

## Backend

- Python
- Flask
- SQLite

## Frontend

- HTML5
- CSS3
- JavaScript
- Chart.js

## Analysis

- Static File Analysis
- APK Analysis
- PCAP Analysis
- Risk Scoring

## Deployment

- GitHub
- Render

---

# 📂 Project Structure

```
MAAD/
│
├── analyzer.py
├── app.py
├── create_db.py
├── database.db
│
├── static/
│   └── style.css
│
├── templates/
│   ├── login.html
│   ├── dashboard.html
│   ├── logs.html
│   ├── reports.html
│   └── threats.html
│
├── uploads/
│
└── README.md
```

---

# 🚀 Installation

Clone the repository

```bash
git clone https://github.com/thevashishta/maad-project.git
```

Go inside the folder

```bash
cd maad-project
```

Install dependencies

```bash
pip install -r requirements.txt
```

Run the application

```bash
python app.py
```

Open browser

```
http://127.0.0.1:5000
```

---

# 🔑 Demo Credentials

Username

```
admin
```

Password

```
1234
```

---

# 🔬 Analysis Workflow

1. User Login
2. Upload Suspicious File
3. File Validation
4. Malware Analysis
5. Indicator Detection
6. Risk Score Generation
7. Dashboard Visualization
8. PDF Report Generation

---

# 📊 Supported File Types

- APK
- TXT
- CSV
- PCAP
- PCAPNG

---

# 📈 Dashboard Modules

- Dashboard
- Threats
- Logs
- Reports
- Live Charts
- Alerts
- Risk Score

---

# 📄 Report Includes

- File Information
- Risk Score
- Risk Level
- Detected URLs
- Detected IPs
- Indicators
- Security Recommendations

---

# 🔒 Security Features

- Login Authentication
- Session Management
- File Type Validation
- Risk Classification
- Report Generation

---

# 📷 Screenshots

## Login Page

> Add screenshot here

---

## Dashboard

> Add screenshot here

---

## File Upload

> Add screenshot here

---

## Analysis Result

> Add screenshot here

---

## PDF Report

> Add screenshot here

---

# 🛣️ Roadmap

## Version 1.0

- Login
- Dashboard
- Upload
- Reports
- Risk Engine

## Version 1.1

- Better Dashboard
- Better Reports
- IOC Section

## Version 1.2

- APK Improvements
- PCAP Improvements
- Registry Analysis

## Version 2.0

- VirusTotal Integration
- YARA Rules
- MITRE ATT&CK Mapping
- Threat Intelligence

## Version 3.0

- AI Malware Explanation
- Sandbox Integration
- Docker Deployment
- Multi-user Support

---

# 📚 Future Improvements

- VirusTotal API
- YARA Support
- AI Threat Detection
- Docker Sandbox
- Memory Analysis
- Threat Intelligence Feeds
- Live Packet Monitoring
- Email Alerts

---

# 👨‍💻 Author

**Gaurav Singh**

Cybersecurity Enthusiast | SOC Analyst | Malware Analysis | Python | Flask

GitHub:
https://github.com/thevashishta

---

# ⭐ If you found this project useful, please consider giving it a Star.
