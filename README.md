# PhishGuard Enterprise

A **cybersecurity phishing detection dashboard** with ML-powered analysis, VirusTotal integration, RDAP lookups, and CLI reconnaissance scanners. Built for threat analysts and security researchers.

![PhishGuard Enterprise](https://img.shields.io/badge/status-beta-blue?style=flat-square)
![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square)
![PyQt6](https://img.shields.io/badge/PyQt6-GUI-green?style=flat-square)

## Features

### Core Scanners
- **🧠 ML Engine** — Gradient Boosting classifier with handcrafted URL features + TF-IDF n-grams
- **🛡️ VirusTotal** — URL reputation lookup (malicious/harmless/suspicious counts)
- **🕵️ Domain Intelligence** — RDAP registration age analysis (flags <30 day old domains)
- **🔄 Redirect Chain** — Multi-hop detection with domain-change alerts
- **🔒 SSL/TLS Checker** — Certificate validity, expiration, self-signed detection
- **🌐 DNS Records** — A, AAAA, MX, TXT, NS, CNAME lookups via Google DNS
- **📄 Page Analyzer** — Form security, iframe detection, brand impersonation keywords

### Recon Scanners (CLI Wrappers)
- **📜 Deep WHOIS** — python-whois with binary fallback
- **🔬 Advanced DNS** — dnspython with dig fallback, DNSSEC validation
- **⛓️ SSL Chain** — OpenSSL certificate chain inspection
- **🚪 Port Scan** — nmap quick scan (top 100 ports)
- **🌍 Network Tracer** — mtr/traceroute with ASN resolution
- **🛡️ Security Headers** — HSTS, CSP, X-Frame-Options, cookie flags
- **🔎 Shodan** — Host intelligence, vuln detection
- **💉 SQLi Scan** — sqlmap crawl-only mode for injection detection

### UI Features
- Dark theme dashboard with collapsible sections
- Real-time scanner status updates
- Risk score banner (color-coded: red/yellow/green)
- Export to JSON/CSV
- Copy IOCs button (domains, IPs, hashes)
- System tray integration (minimize-to-tray on close)
- Session persistence (restores last URL + window state)

## Installation

### From Source (Recommended)

```bash
# Clone the repository
git clone https://github.com/amandalal007/phishguard-enterprise.git
cd phishguard-enterprise

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# or .venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt

# Run
python regexfunc.py
```

### Optional Scanners

```bash
# For full WHOIS support
pip install python-whois

# For DNS recon
pip install dnspython

# For Shodan integration
pip install shodan
```

### Required System Tools

```bash
# Ubuntu/Debian
sudo apt install nmap mtr curl whois openssl

# Arch Linux
sudo pacman -S nmap mtr curl whois openssl

# sqlmap (for SQLi scanning)
pip install sqlmap
```

## Configuration

Create a `.env` file in the app directory:

```env
VIRUSTOTAL_API_KEY=your_vt_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
SHODAN_API_KEY=your_shodan_api_key_here
```

API keys can also be set via Settings → API Keys in the app.

## Usage

1. **Scan Tab**: Enter any URL, IP, or domain → Click "Scan" or press Enter
2. **Recon Tab**: Run CLI recon tools individually or all at once
3. **History Tab**: View past scans with ML predictions and VirusTotal results
4. **Settings Tab**: Configure API keys, risk thresholds, webhook notifications

### Command Line

```bash
# Run directly
python phisheyemain.py

# Or via installed entry point (if installed via pip)
phishguard
```

## Architecture

```
phisheyemain.py          # Main application (PyQt6 GUI, ML, core scanners)
phisheyescanners.py       # Additional scanner modules + CLI wrappers
phishguard_config.json  # User settings (auto-generated)
phishguard_model.joblib # ML model (auto-generated on first run)
.env                  # API keys (create manually)
```

## Risk Scoring

The composite risk score considers:

| Factor | Points |
|--------|--------|
| ML phishing (confidence) | +35% of confidence |
| Domain < 30 days old | +15 |
| VirusTotal malicious | +3 each (max 15) |
| SSL expired/self-signed | +10 |
| Page security indicators | +3 each (max 15) |
| Weak TLS (1.0/1.1) | +8 |
| Missing security headers (>5) | +5 |
| Shodan vulns | +2 each (max 10) |
| SQLi high risk | +15 |
| Unusual open ports (>3 non-standard) | +5 |

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

MIT License — see [LICENSE](LICENSE) for details.

## Disclaimer

This tool is for **authorized security testing only**. Use responsibly and in compliance with applicable laws and terms of service.