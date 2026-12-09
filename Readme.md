# 🛡️ Python Honeypot & Threat-Score WAF

A lightweight Web Application Firewall (WAF) and interactive **Honeypot Web Shell** built purely with Python standard libraries. It protects web servers against DDoS/flood attacks, directory scanning, and malicious payloads using a dynamic threat-scoring mechanism.

## 🚀 Key Features
* **Threat-Score System:** Tolerates accidental single mistakes by normal users while accumulating penalty points for repeated suspicious behavior (banning IPs once they reach 100 points).
* **Interactive Fake Terminal (Honeypot):** Presents a realistic fake root shell on trap endpoints (`/terminal`, `/shell.php`, etc.). The moment an attacker executes a command, the payload is logged and the IP is immediately banned.
* **DDoS / Flood Protection:** Uses a sliding-window rate limiter to block high-volume request floods.
* **Payload & Bot Filtering:** Detects SQLi/XSS patterns and automated vulnerability scanners (`sqlmap`, `nikto`, `nmap`, etc.).
* **Auto-Sync Ban List:** Automatically synchronizes and cleans expired bans in `banned_ips.json` every 10 minutes via a background thread.

## ⚙️ Installation & Usage
No external dependencies are required (Python 3.8+ is sufficient):

```bash
git clone https://github.com/mcahtyt/HoneyShield/
cd python-honeypot-waf
python main.py
```

The server starts on port `8080` by default. You can customize thresholds, trap paths, and whitelisted IPs inside `config.py`.

## 📂 Project Structure
* `config.py` – Security thresholds, rule lists, and the fake terminal HTML interface.
* `security_engine.py` – Threat-scoring logic, persistent JSON ban management, and logging.
* `main.py` – Multi-threaded HTTP server and request inspection handler.
