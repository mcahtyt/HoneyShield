# --- GÜVENLİK AYARLARI ---
BAN_THRESHOLD = 100
SCORE_WINDOW = 60
BAN_DURATION = 3600  # Tuzak yakalamalarında 1 saat ban
SYNC_INTERVAL = 600  # 10 dakikada bir JSON güncellemesi
BAN_FILE = "banned_ips.json"

# Asla banlanmayacak güvenilir IP adresleri (Örn: ["127.0.0.1"])
WHITELIST_IPS = []

FLOOD_WINDOW = 10
FLOOD_MAX_REQUESTS = 40

HARD_ATTACK_AGENTS = ["sqlmap", "nikto", "masscan", "hydra", "gobuster"]
SOFT_BOT_AGENTS = ["python-requests", "curl", "wget"]
SUSPICIOUS_PATHS = ["/.env", "/wp-admin", "/phpmyadmin", "../", "/etc/passwd"]

# Sahte Terminal (Honeypot) Yolları
HONEYPOT_TERMINAL_PATHS = [
    "/terminal",
    "/shell.php",
    "/admin_secret_login",
    "/cmd",
    "/webadmin",
]

MALICIOUS_PAYLOADS = [
    "union select",
    "union+select",
    "' or 1=1",
    "<script>",
    "javascript:",
    "exec(",
]

# Sahte Web Terminal HTML Arayüzü
FAKE_TERMINAL_HTML = """<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <title>Root Server Web Shell v2.4</title>
    <style>
        body { background: #0d0d0d; color: #00ff41; font-family: monospace; padding: 20px; }
        .box { max-width: 800px; margin: auto; border: 1px solid #00ff41; padding: 20px; }
        .header { border-bottom: 1px solid #333; padding-bottom: 10px; margin-bottom: 15px; color: #ff3333; }
        #output { height: 220px; overflow-y: auto; background: #050505; padding: 10px; margin-bottom: 15px; }
        .input-line { display: flex; }
        input { background: transparent; border: none; color: #00ff41; font-family: inherit; font-size: 16px; width: 100%; outline: none; margin-left: 8px; }
        button { background: #00ff41; color: #000; border: none; padding: 6px 12px; font-weight: bold; cursor: pointer; }
    </style>
</head>
<body>
    <div class="box">
        <div class="header">[ROOT ACCESS GRANTED] Ubuntu 22.04.3 LTS x86_64</div>
        <div id="output"><div>System authenticated as root@prod-server-01...</div><br></div>
        <div class="input-line">
            <span>root@prod-server:~#</span>
            <input type="text" id="cmdInput" placeholder="whoami, ls -la..." autofocus onkeypress="if(event.key==='Enter') runCmd()">
            <button onclick="runCmd()">Çalıştır</button>
        </div>
    </div>
    <script>
        function runCmd() {
            const cmd = document.getElementById('cmdInput').value;
            if(!cmd) return;
            const out = document.getElementById('output');
            out.innerHTML += `<div><span style="color:#fff">root@prod-server:~#</span> ${cmd}</div>`;
            document.getElementById('cmdInput').value = '';
            fetch('/honeypot_exec', {
                method: 'POST',
                headers: {'Content-Type': 'application/x-www-form-urlencoded'},
                body: 'cmd=' + encodeURIComponent(cmd)
            }).then(r => r.text()).then(d => {
                out.innerHTML += `<div style="color:#ff3333; margin-top:5px;">${d}</div><br>`;
                out.scrollTop = out.scrollHeight;
            });
        }
    </script>
</body>
</html>"""
