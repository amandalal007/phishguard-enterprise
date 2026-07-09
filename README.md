# 🛡️ PhishGuard Enterprise

<p align="center">
  <img src="https://img.shields.io/badge/status-beta-blue?style=flat-square" />
  <img src="https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square" />
  <img src="https://img.shields.io/badge/PyQt6-GUI-green?style=flat-square" />
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" />
  <img src="https://img.shields.io/badge/CI-passing-brightgreen?style=flat-square&logo=github" />
</p>

<p align="center">
  <b>A machine-learning phishing-detection dashboard for threat analysts & security researchers.</b><br/>
  Combines an on-device ML classifier, VirusTotal reputation, RDAP domain intelligence, and 18 modular recon scanners into a single dark-theme PyQt6 workspace with a composite 0–100 risk score.
</p>

---

## ✨ Highlights

- **🧠 On-device ML engine** — Gradient-Boosting classifier trained on URL handcrafted features + TF-IDF n-grams (no cloud dependency for the core verdict)
- **🛡️ VirusTotal integration** — live malicious / harmless / suspicious reputation counts
- **🕵️ Domain intelligence** — RDAP registration-age analysis (flags domains younger than 30 days)
- **🔄 Redirect-chain analysis** — multi-hop detection with domain-change alerts
- **⛓️ 18 recon scanners** — WHOIS, DNS/DNSSEC, SSL chain, port scan, traceroute + ASN, security headers, Shodan, SQLi (sqlmap), and more
- **📊 Composite risk score** — transparent 0–100 score blending ML confidence, reputation, crypto, and network signals
- **🗂️ History & export** — SQLite-backed scan history; export IOCs and results to JSON/CSV
- **💻 Polished UX** — dark theme, collapsible sections, system-tray minimize, session persistence, webhook notifications

## 🧩 Feature Map

| Area | Capabilities |
|------|--------------|
| **Core analysis** | ML phishing verdict, VirusTotal lookup, RDAP age check, redirect-chain tracing, SSL/TLS validation, DNS records (A/AAAA/MX/TXT/NS/CNAME), page-form & brand-impersonation analysis |
| **Recon scanners** | Deep WHOIS, Advanced DNS (+DNSSEC), SSL chain, Port scan (nmap top-100), Network tracer (mtr + ASN), Security headers, Shodan host intel, SQLi scan (sqlmap) |
| **Workspace** | Dark dashboard, real-time scanner status, color-coded risk banner, JSON/CSV export, IOC copy button, tray integration, session restore |

## 🚀 Getting Started

### Prerequisites

- Python **3.9+**
- System tools (Linux): `sudo apt install nmap mtr curl whois openssl`  ·  (Arch): `sudo pacman -S nmap mtr curl whois openssl`
- Optional Python extras: `pip install python-whois dnspython shodan sqlmap`

### Install & Run

```bash
# Clone
git clone https://github.com/amandalal007/phishguard-enterprise.git
cd phishguard-enterprise

# Virtual environment (recommended)
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# Dependencies
pip install -r requirements.txt

# Launch
python phisheyemain.py
```

Or, after `pip install .`, use the `phishguard` entry point.

## 🔑 Configuration

Create a `.env` file in the project root (API keys are also settable via **Settings → API Keys**):

```env
VIRUSTOTAL_API_KEY=your_vt_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
SHODAN_API_KEY=your_shodan_api_key_here
```

> Note: `.env`, the trained model (`*.joblib`), and local databases are git-ignored — your keys and data never leave your machine.

## 🖱️ Usage

1. **Scan** — enter a URL / IP / domain → *Scan* (or Enter)
2. **Recon** — run individual CLI recon tools or *Run All*
3. **History** — review past scans with ML + VirusTotal results
4. **Settings** — API keys, risk thresholds, webhook notifications

## 🧱 Architecture

```
phisheyemain.py        # PyQt6 GUI, ML engine, core scanners, app entry point
phisheyescanners.py    # 18 modular scanner classes (recon + page analysis)
phishguard_config.json # user settings (auto-generated)
phishguard_model.joblib# trained ML model (auto-generated on first run)
.env                   # API keys (created manually, git-ignored)
```

## 📐 Risk Scoring

The composite 0–100 score blends weighted signals:

| Signal | Weight |
|--------|--------|
| ML phishing confidence | +35% of confidence |
| Domain age < 30 days | +15 |
| VirusTotal malicious hits | +3 each (max 15) |
| SSL expired / self-signed | +10 |
| Page security indicators | +3 each (max 15) |
| Weak TLS (1.0 / 1.1) | +8 |
| Missing security headers (>5) | +5 |
| Shodan vulnerabilities | +2 each (max 10) |
| SQLi high risk | +15 |
| Unusual open ports (>3 non-standard) | +5 |

## 🤝 Contributing

1. Fork the repo
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Commit (`git commit -m "Add feature"`)
4. Push (`git push origin feature/your-feature`)
5. Open a Pull Request

## 📄 License

Released under the [MIT License](LICENSE).

## ⚠️ Disclaimer

For **authorized security testing only**. Use responsibly and in compliance with applicable laws and the terms of service of any third-party APIs you query.
