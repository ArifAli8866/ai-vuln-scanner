<div align="center">
  <img width="260" height="260" src="https://img.icons8.com/nolan/256/bug.png" alt="AI Vulnerability Scanner"/>
  <h1 align="center">AI Vulnerability Scanner 🔐</h1>
  <p align="center">Intelligent Cybersecurity Analysis Powered by Groq LLaMA-3 AI · Port Scanning · HTTP Auditing · AI Reports</p>
</div>

<div align="center">
  <img src="https://img.shields.io/github/stars/ArifAli8866/ai-vuln-scanner" alt="stars"/>
  <img src="https://img.shields.io/github/forks/ArifAli8866/ai-vuln-scanner" alt="forks"/>
  <img src="https://img.shields.io/github/issues/ArifAli8866/ai-vuln-scanner" alt="issues"/>
  <img src="https://img.shields.io/github/license/ArifAli8866/ai-vuln-scanner" alt="license"/>
  <br/>
  <img src="https://img.shields.io/badge/Python-3.10+-darkgreen" alt="python"/>
  <img src="https://img.shields.io/badge/AI-Groq_LLaMA--3_70B-darkblue" alt="groq"/>
  <img src="https://img.shields.io/badge/Scanner-Nmap_Port_Scan-darkred" alt="nmap"/>
  <img src="https://img.shields.io/badge/Framework-FastAPI-teal" alt="fastapi"/>
  <img src="https://img.shields.io/badge/Platform-Linux%20%2F%20Pop!__OS-blueviolet" alt="platform"/>
</div>

<div align="center">
  <a href="https://github.com/ArifAli8866/ai-vuln-scanner">
    <img src="https://img.shields.io/static/v1?label=Contribute&message=%E2%9D%A4&logo=GitHub&color=darkgreen" alt="contribute"/>
  </a>
</div>

<p align="center">Built by <a href="https://portfolio-lovat-five-67.vercel.app/#home"><strong>Arif Ali</strong></a> · Security Tool Developer &amp; AI Enthusiast</p>

<h2 align="center"><strong>Explore the Project:</strong></h2>

<div align="center">
  <a href="https://github.com/ArifAli8866/ai-vuln-scanner">
    <img src="https://img.shields.io/badge/Full_Source_Code-View_Repo-blue?style=for-the-badge&logo=github" alt="Source Code"/>
  </a>
  &nbsp;
  <a href="#%EF%B8%8F-installation">
    <img src="https://img.shields.io/badge/Quick_Start-Installation_Guide-00ff88?style=for-the-badge&logo=rocket&logoColor=white" alt="Quick Start"/>
  </a>
</div>

<p align="center"><sub><em>⚠️ For authorized security testing only — only scan systems you own or have written permission to test.</em></sub></p>

---

## Quick Navigation

### [✨ Features](#-features)
Automated port scanning, HTTP security audits, AI-powered vulnerability analysis, PDF reports, and an interactive AI security chatbot.

### [⚙️ Installation](#%EF%B8%8F-installation)
Step-by-step setup for Pop!_OS and Linux. Free Groq API key required — no credit card needed.

### [🚀 Usage Guide](#-usage)
How to scan targets, read results, chat with the AI analyst, and export professional security reports.

### [🏗️ Architecture](#%EF%B8%8F-system-architecture)
System design diagrams, component flowcharts, and full tech stack breakdown.

---

## 🌟 Overview

The **AI Vulnerability Scanner** bridges the gap between raw security data and human understanding. Traditional scanners tell you *what* is vulnerable — this tool tells you *why it matters*, *how attackers exploit it*, and *exactly how to fix it*.

```
  Traditional Scanner   →   "Port 22 open (SSH)"

  AI Vuln Scanner       →   Port 22 is open running OpenSSH 8.2.
                            Attackers brute-force credentials using
                            tools like Hydra. Fix: disable password
                            auth and enforce SSH key-only login.
```

**Who is this for?**

| 👨‍💻 Developers | 🔍 Security Researchers | 🎓 Students | 🏢 Organizations |
|:---:|:---:|:---:|:---:|
| Test apps before deployment | Automate vuln analysis | Learn by real examples | Audit system security |

---

## ✨ Features

```
╔══════════════════════════════════════════════════════════════════╗
║                        CORE FEATURES                            ║
╠══════════════════════════════════════════════════════════════════╣
║  🔌  Automated Port Scanning       Nmap top-100 port scan       ║
║  🌐  HTTP Security Header Audit    8+ critical headers checked  ║
║  🤖  AI Vulnerability Analysis     LLaMA-3 70B via Groq         ║
║  💬  Interactive AI Chatbot        Ask any security question     ║
║  📄  PDF Report Generation         Professional export          ║
║  📦  JSON Data Export              Raw structured output         ║
║  📋  Session Scan History          Track all your scans         ║
║  ⚡  Live Progress Indicators      Real-time scan feedback      ║
╚══════════════════════════════════════════════════════════════════╝
```

### 🔍 What Gets Scanned

| Category | What Is Checked |
|:---|:---|
| **Open Ports** | Top 100 ports, service names, version fingerprinting |
| **HTTP Headers** | HSTS, CSP, X-Frame-Options, XSS-Protection, Referrer-Policy + more |
| **SSL / TLS** | HTTPS enforcement, certificate validity |
| **Server Disclosure** | Server header leakage, X-Powered-By exposure |
| **Cookies** | Missing Secure flag, missing HttpOnly flag |
| **Sensitive Paths** | `/admin`, `/.env`, `/phpmyadmin`, `/wp-admin` |
| **Directory Listing** | Exposed directory index pages |

### 🤖 What the AI Produces Per Vulnerability

```
  ✦  Plain English explanation of what the vulnerability is
  ✦  Risk severity  —  Critical / High / Medium / Low / Info
  ✦  Severity score  —  0 to 10
  ✦  Affected component  —  exactly what is vulnerable
  ✦  Step-by-step attack scenario  —  how a hacker exploits it
  ✦  Real-world damage potential  —  what can actually happen
  ✦  Specific remediation steps  —  how to fix it right now
  ✦  CVE references  —  when applicable
```

---

## 🏗️ System Architecture

```
┌────────────────────────────────────────────────────────────────────────────────┐
│                         AI VULNERABILITY SCANNER                               │
│                                                                                │
│   ┌──────────────┐     HTTP/REST      ┌──────────────────────────────────┐    │
│   │   Browser    │◄──────────────────►│        FastAPI Backend           │    │
│   │  (Frontend)  │                    │           main.py                │    │
│   │  index.html  │                    └──────────────┬───────────────────┘    │
│   └──────────────┘                                   │                        │
│                                          ┌───────────┼───────────┐            │
│                                          ▼           ▼           ▼            │
│                                   ┌──────────┐ ┌─────────┐ ┌──────────┐     │
│                                   │ scanner  │ │   ai_   │ │  report_ │     │
│                                   │   .py    │ │analyzer │ │generator │     │
│                                   └────┬─────┘ └────┬────┘ └────┬─────┘     │
│                                        │             │            │            │
│                              ┌─────────┴──┐    ┌────┴─────┐  ┌──┴───────┐   │
│                              │    NMAP    │    │ GROQ API │  │  PDF/JSON│   │
│                              │  HTTP Scan │    │ LLaMA-3  │  │  Reports │   │
│                              └────────────┘    └──────────┘  └──────────┘   │
└────────────────────────────────────────────────────────────────────────────────┘
```

### Component Flow

```mermaid
flowchart TD
    A[👤 User enters target URL or IP] --> B[FastAPI /scan endpoint]
    B --> C{Scanning Layer}
    C --> D[🔌 Nmap Port Scanner]
    C --> E[🌐 HTTP Header Scanner]
    D --> F[Open ports · services · versions]
    E --> G[Missing headers · cookie issues · findings]
    F --> H[Combine all scan data]
    G --> H
    H --> I[🤖 Groq LLaMA-3 AI Analysis]
    I --> J[Structured JSON vulnerability report]
    J --> K{Deliver Results}
    K --> L[📊 Live Dashboard UI]
    K --> M[📄 PDF Report]
    K --> N[📦 JSON Export]

    style A fill:#0a1520,stroke:#00e5ff,color:#c8e8f0
    style I fill:#0a1520,stroke:#00ff88,color:#c8e8f0
    style L fill:#0a1520,stroke:#ff8800,color:#c8e8f0
    style M fill:#0a1520,stroke:#ff3355,color:#c8e8f0
    style N fill:#0a1520,stroke:#2266ff,color:#c8e8f0
```

---

## 🔄 How It Works

**Step 1 — Enter Your Target**
```
https://example.com   OR   192.168.1.1   OR   mydomain.com
```

**Step 2 — Automated Security Scanning**

| 🔌 Nmap Port Scan | 🌐 HTTP Security Audit |
|:---|:---|
| Top 100 ports scanned | Security headers checked |
| Service name detection | Cookie security flags |
| Version fingerprinting | Sensitive paths probed |
| OS detection attempt | SSL/TLS enforcement check |

**Step 3 — AI Analysis via Groq LLaMA-3 70B**

Raw scan data is structured and sent to LLaMA-3, which returns a complete JSON analysis — risk level, per-vulnerability breakdowns, attack scenarios, and a prioritized fix plan.

**Step 4 — Results Delivered**

```
  🖥️  Live Dashboard    →   Interactive cards with expandable vuln details
  📄  PDF Report        →   Professional document ready to share or archive
  📦  JSON Export       →   Structured data for integrations or further use
```

---

## 🛠️ Tech Stack

| Layer | Technology | Purpose |
|:---|:---:|:---|
| **Frontend** | HTML5 / CSS3 / Vanilla JS | Cyberpunk terminal UI, zero build step |
| **Backend** | Python 3.10+ | Core application logic |
| **API Framework** | FastAPI + Uvicorn | REST endpoints, async, auto-docs at `/docs` |
| **Port Scanner** | python-nmap + Nmap | Network reconnaissance |
| **HTTP Scanner** | httpx / requests | Web security header auditing |
| **AI Engine** | Groq API (LLaMA-3 70B) | Vulnerability analysis and chat |
| **PDF Generator** | ReportLab | Professional report creation |

---

## 📁 Project Structure

```
ai-vuln-scanner/
│
├── 📄 main.py               ← FastAPI server, all API routes, serves frontend
├── 🔍 scanner.py            ← Nmap + HTTP security scanning engine
├── 🤖 ai_analyzer.py        ← Groq AI analysis + AI chat functions
├── 📋 report_generator.py   ← PDF and JSON report creation
├── 📦 requirements.txt      ← All Python dependencies
├── 🔑 .env                  ← API keys and config (never commit this!)
│
└── 📁 frontend/
    └── 🌐 index.html        ← Complete UI — cyberpunk terminal design
```

---

## ⚙️ Installation

### Prerequisites

```bash
# Verify Python is 3.10 or higher
python3 --version

# Install system tools
sudo apt update && sudo apt install -y python3 python3-pip python3-venv nmap git
```

### 1. Clone the repository

```bash
git clone https://github.com/ArifAli8866/ai-vuln-scanner.git
cd ai-vuln-scanner
```

### 2. Create virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Python packages

```bash
pip install -r requirements.txt
```

### 4. Get your free Groq API key

```
1. Visit   →   https://console.groq.com
2. Sign up (free — no credit card required)
3. Go to   →   API Keys → Create API Key
4. Copy your key  (it starts with  gsk_...)
```

### 5. Configure environment

```bash
nano .env
```

```env
GROQ_API_KEY=gsk_your_actual_key_here
HOST=0.0.0.0
PORT=8000
```

### 6. Run the server

```bash
# Nmap needs sudo on Linux for full port scanning
sudo venv/bin/python main.py
```

### 7. Open in browser

```
http://localhost:8000
```

---

## 🚀 Usage

### Running a Scan

```
1. Enter your target in the input field:
     Domain  →  example.com
     URL     →  https://mysite.com
     IP      →  192.168.1.1

2. Click  ▶ INITIATE SCAN

3. Watch the live progress:
     01 · PORT SCAN  →  02 · HTTP AUDIT  →  03 · AI ANALYSIS  →  04 · COMPLETE

4. Results appear after 30–60 seconds
```

### Reading Your Results

```
RISK BANNER    →   Overall threat level + 0-10 AI risk score

VULN CARDS     →   Click any card to expand full detail:
                     What it is · How hackers use it · How to fix it

OPEN PORTS     →   All open ports with service names and versions

HTTP AUDIT     →   Missing security headers and interesting findings

ACTION PLAN    →   AI-ordered list of what to fix first
```

### Using the AI Chat

Switch to the **◈ AI CHAT** tab. The AI automatically has context from your last scan.

```
"Explain the SSH vulnerability you found"
"How do I add Content-Security-Policy in Nginx?"
"What does a severity score of 8 mean?"
"Is port 3306 being open dangerous?"
"What is the OWASP Top 10?"
```

---

## 📊 Vulnerability Detection

### Severity Scale

| Score | Level | Meaning |
|:---:|:---:|:---|
| 9–10 | 🔴 **Critical** | Immediate exploitation likely — fix today |
| 7–8 | 🟠 **High** | Serious risk — fix this week |
| 4–6 | 🟡 **Medium** | Moderate risk — plan remediation |
| 1–3 | 🔵 **Low** | Minor issue — fix in next cycle |
| 0 | ⚪ **Info** | Informational only — no direct risk |

### Detection Coverage

```mermaid
pie title Vulnerability Categories Detected
    "Network Ports and Services" : 30
    "HTTP Security Headers" : 25
    "Web Application Issues" : 20
    "SSL / TLS" : 10
    "Information Disclosure" : 10
    "Cookie Security" : 5
```

### Common Vulnerabilities Detected

| Vulnerability | Category | Typical Severity |
|:---|:---:|:---:|
| SSH on default port 22 | Network | 🟠 High |
| FTP open (port 21) | Network | 🟠 High |
| RDP exposed (port 3389) | Network | 🔴 Critical |
| Missing HSTS header | HTTP | 🟡 Medium |
| Missing Content-Security-Policy | HTTP | 🟡 Medium |
| X-Frame-Options absent | HTTP | 🟡 Medium |
| Server header exposed | Disclosure | 🔵 Low |
| Admin panel reachable | Web | 🟠 High |
| Cookie without Secure flag | Cookie | 🟡 Medium |
| Directory listing enabled | Web | 🟡 Medium |

---

## 📸 UI Preview

```
┌──────────────────────────────────────────────────────────────────────┐
│  ⬡ VULN·SCANNER     AI-POWERED SECURITY // GROQ LLAMA-3   ● ONLINE  │
├──────────────────────────────────────────────────────────────────────┤
│  ▶ SCAN    ◈ AI CHAT    ≡ HISTORY                                    │
├──────────────────────────────────────────────────────────────────────┤
│  ┌────────────────────────────────────────────────┐ ┌─────────────┐ │
│  │ ► https://example.com                          │ │ ▶ SCAN      │ │
│  └────────────────────────────────────────────────┘ └─────────────┘ │
├──────────────────────────────────────────────────────────────────────┤
│  THREAT ASSESSMENT                                      ╭──────────╮ │
│  HIGH                                                   │   7.5    │ │
│  5 vulnerabilities found — review action plan below     │  / 10    │ │
│                                                         ╰──────────╯ │
├──────────────────────────────────────────────────────────────────────┤
│  ⚠ VULNERABILITIES [ 5 FOUND ]                                       │
│  ╔══════════════════════════════════════════════╗ 🟠 HIGH  7/10 ▼  │
│  ║ VULN-001  SSH Service on Default Port (22)   ║                   │
│  ╚══════════════════════════════════════════════╝                   │
│  ╔══════════════════════════════════════════════╗ 🟡 MED   5/10 ▼  │
│  ║ VULN-002  Missing HSTS Header                ║                   │
│  ╚══════════════════════════════════════════════╝                   │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 🤖 AI Analysis Output Example

```json
{
  "id": "VULN-001",
  "title": "SSH Service Exposed on Default Port",
  "severity": "High",
  "severity_score": 7,
  "affected_component": "Port 22/tcp (OpenSSH)",
  "description": "SSH is running on port 22 and is publicly reachable. Automated bots
    continuously scan the internet probing this exact port for weak credentials.",
  "how_attackers_exploit": "Tools like Hydra and Medusa perform rapid brute-force attacks.
    Leaked credential databases are also tested automatically.",
  "real_world_impact": "Full shell access to the server — enabling data theft,
    ransomware deployment, or using the box as a pivot for deeper attacks.",
  "remediation": "1. Disable password auth in /etc/ssh/sshd_config
    2. Use SSH key pairs only  (ssh-keygen -t ed25519)
    3. Move SSH to a non-standard port
    4. sudo apt install fail2ban
    5. Restrict by IP using ufw or iptables",
  "references": ["CVE-2023-38408", "https://www.openssh.com/security.html"]
}
```

---

## 📄 Report Generation

### PDF Report Contents

```
Section 1   Cover page — target, date, risk score
Section 2   Executive Summary — plain English overview
Section 3   Full vulnerability list with all details
Section 4   Priority action plan table
Section 5   Open ports table
Section 6   Compliance notes — OWASP / PCI-DSS
Footer      Generated by AI Vulnerability Scanner · Arif Ali
```

### JSON Export Structure

```json
{
  "report_metadata": {
    "generated_at": "2025-01-01T12:00:00",
    "target": "https://example.com",
    "tool": "AI Vulnerability Scanner"
  },
  "scan_results": { "nmap_results": {}, "http_results": {} },
  "ai_analysis":  { "overall_risk_level": "High", "vulnerabilities": [] }
}
```

---

## 🔧 Configuration

### `.env` Options

```env
GROQ_API_KEY=gsk_your_key_here    # Required — free at console.groq.com
HOST=0.0.0.0                       # Listen on all interfaces
PORT=8000                          # Server port
```

### Switching AI Model

In `ai_analyzer.py` line 10:

```python
GROQ_MODEL = "llama-3.3-70b-versatile"   # Best quality (default)
# GROQ_MODEL = "llama-3.1-8b-instant"    # Faster, lighter
# GROQ_MODEL = "mixtral-8x7b-32768"      # Alternative option
```

### Adjusting Scan Depth

In `scanner.py`:

```python
# Fast — top 100 ports (default)
nm.scan(hosts=host, arguments="-sV -T4 --top-ports 100")

# Deep — all 65535 ports (thorough but slow)
nm.scan(hosts=host, arguments="-sV -T3 -p-")

# Quick — top 20 ports only
nm.scan(hosts=host, arguments="-sV -T5 --top-ports 20")
```

---

## 🚧 Limitations

> - Requires `sudo` on Linux for full Nmap port scan capability
> - Groq free tier has rate limits — may slow down under heavy use
> - AI analysis quality depends on the richness of scan data returned
> - Does not perform active exploitation (intentional — this is not a pen-test framework)
> - No persistent database — scan history resets when server restarts
> - HTTP scanning may trigger WAF or IDS alerts on hardened targets

---

## 🔮 Future Plans

```
v1.1  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
      [ ] SQLite persistent scan history
      [ ] User authentication system
      [ ] Scheduled / recurring scans

v1.2  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
      [ ] OWASP ZAP deep web scanning integration
      [ ] Nikto web server scanner integration
      [ ] Live CVE database lookup

v1.3  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
      [ ] Real-time threat monitoring dashboard
      [ ] Email and Slack alert notifications
      [ ] Multi-target batch scanning

v2.0  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
      [ ] ML-based vulnerability prediction
      [ ] Automated patch suggestion engine
      [ ] Bug bounty platform integration
      [ ] AI penetration testing assistant
```

---

## 👨‍💻 Developer

<div align="center">
  <img width="120" height="120" src="https://avatars.githubusercontent.com/ArifAli8866" alt="Arif Ali"/>
  <h3 align="center">Arif Ali</h3>
  <p align="center">Security Tool Developer &amp; AI Enthusiast</p>
  <p align="center"><em>"Building tools that make cybersecurity accessible to everyone."</em></p>
</div>

<div align="center">

  [![LinkedIn](https://img.shields.io/badge/LinkedIn-Arif_Ali-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/arif-ali-23a38032a/)
  [![Portfolio](https://img.shields.io/badge/Portfolio-Visit_Site-00ff88?style=for-the-badge&logo=vercel&logoColor=white)](https://portfolio-lovat-five-67.vercel.app/#home)
  [![GitHub](https://img.shields.io/badge/GitHub-ArifAli8866-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/ArifAli8866)
  <br/>
  [![YouTube](https://img.shields.io/badge/YouTube-Channel-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://www.youtube.com/channel/UCVf8bI6hJLM_4F_7ILHMlGQ)
  [![Instagram](https://img.shields.io/badge/Instagram-arifali.2007-E4405F?style=for-the-badge&logo=instagram&logoColor=white)](https://www.instagram.com/arifali.2007/)
  [![X](https://img.shields.io/badge/X_(Twitter)-arifali8866-000000?style=for-the-badge&logo=x&logoColor=white)](https://x.com/arifali8866)
  [![Blog](https://img.shields.io/badge/Blog-Blogspot-FF5722?style=for-the-badge&logo=blogger&logoColor=white)](https://codeandcreativitywitharif.blogspot.com/)

</div>

---

<div align="center">

### ⭐ Found this useful? Please star the repo!

<img src="https://img.shields.io/github/stars/ArifAli8866/ai-vuln-scanner?style=for-the-badge&color=00ff88" alt="stars"/>
&nbsp;
<img src="https://img.shields.io/github/forks/ArifAli8866/ai-vuln-scanner?style=for-the-badge&color=00e5ff" alt="forks"/>

<br/><br/>

<sub>© 2025 <strong>Arif Ali</strong> · AI Vulnerability Scanner · Python · FastAPI · Groq AI · Nmap</sub>
<br/>
<sub>⚠️ For authorized security testing only — unauthorized scanning is illegal.</sub>

</div>
