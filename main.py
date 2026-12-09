import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from config import *
from security_engine import *


class HoneypotSecurityHandler(BaseHTTPRequestHandler):

    def inspect_request(self, body_data=""):
        ip = self.client_address[0]
        if ip in WHITELIST_IPS:
            return True

        if is_ip_banned(ip):
            self.send_msg(403, "403 Forbidden - IP adresiniz kara listede.")
            return False

        now = time.time()
        ua = self.headers.get("User-Agent", "").lower()
        path = self.path.lower()
        content = f"{path} {body_data.lower()}"

        # Flood / DDoS Kontrolü
        request_logs[ip] = [t for t in request_logs[ip] if now - t < FLOOD_WINDOW]
        request_logs[ip].append(now)
        if len(request_logs[ip]) > FLOOD_MAX_REQUESTS:
            ban_ip(ip, f"Flood saldirisi ({len(request_logs[ip])} istek)")
            self.send_msg(429, "429 Too Many Requests - Cok fazla istek.")
            return False

        # Payload (SQLi / XSS) Kontrolü
        if path != "/honeypot_exec":
            for p in MALICIOUS_PAYLOADS:
                if p in content and add_threat_score(ip, 50, f"Payload ({p})"):
                    self.send_msg(403, "403 Forbidden - Zararli istek.")
                    return False

        # Bot / Tarama Araçları Kontrolü
        for agent in HARD_ATTACK_AGENTS:
            if agent in ua and add_threat_score(ip, 50, f"Saldiri araci ({agent})"):
                self.send_msg(403, "403 Forbidden - Engellendiniz.")
                return False

        for agent in SOFT_BOT_AGENTS:
            if agent in ua and add_threat_score(ip, 15, f"Bot araci ({agent})"):
                self.send_msg(403, "403 Forbidden - Bot engellendi.")
                return False

        # Şüpheli Dizin Kontrolü
        for bad_path in SUSPICIOUS_PATHS:
            if bad_path in path:
                if add_threat_score(ip, 15, f"Supheli dizin ({path})"):
                    self.send_msg(403, "403 Forbidden - Banlandiniz.")
                else:
                    self.send_msg(404, "404 Not Found - Sayfa bulunamadi.")
                return False

        return True

    def send_msg(self, code, text, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-type", f"{ctype}; charset=utf-8")
        self.end_headers()
        self.wfile.write(text.encode("utf-8"))

    def do_GET(self):
        if not self.inspect_request():
            return
        if self.path.lower() in HONEYPOT_TERMINAL_PATHS:
            print(
                f"\033[95m[TUZAK] {self.client_address[0]} sahte terminale girdi!\033[0m"
            )
            self.send_msg(200, FAKE_TERMINAL_HTML, "text/html")
            return
        self.send_msg(200, "Guvenli baglanti basarili.")

    def do_POST(self):
        ip = self.client_address[0]
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="ignore") if length else ""

        if not self.inspect_request(body):
            return

        if self.path.lower() == "/honeypot_exec":
            cmd = urllib.parse.parse_qs(body).get("cmd", ["Bilinmeyen"])[0]
            ban_ip(ip, f"HONEYPOT YAKALAMASI! Komut: '{cmd}'", is_honeypot=True)
            self.send_msg(
                403, f"[UYARI] Honeypot tuzagi! '{cmd}' kaydedildi ve {ip} BANLANDI."
            )
            return

        self.send_msg(200, "Guvenli POST verisi islendi.")

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=sync_banned_ips_worker, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", 8080), HoneypotSecurityHandler)
    print("Güvenlik Duvarı & Honeypot 8080 portunda aktif...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
