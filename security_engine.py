import json
import os
import threading
import time
from collections import defaultdict
from config import *

request_logs = defaultdict(list)
threat_scores = defaultdict(lambda: {"score": 0, "last_updated": time.time()})
file_lock = threading.Lock()


def load_banned_ips():
    if os.path.exists(BAN_FILE):
        try:
            with open(BAN_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except json.JSONDecodeError:
            return {}
    return {}


def save_banned_ips(banned_dict):
    with open(BAN_FILE, "w", encoding="utf-8") as f:
        json.dump(banned_dict, f, indent=4)


banned_ips = load_banned_ips()


def sync_banned_ips_worker():
    global banned_ips
    while True:
        time.sleep(SYNC_INTERVAL)
        with file_lock:
            now = time.time()
            merged = {**banned_ips, **load_banned_ips()}
            active = {ip: exp for ip, exp in merged.items() if now < exp}
            removed = len(merged) - len(active)
            banned_ips = active
            save_banned_ips(banned_ips)
            print(
                f"\033[96m[SENKRONİZASYON] Aktif Ban: {len(banned_ips)} | Silinen: {removed}\033[0m"
            )


def send_alert(ip, reason, is_honeypot=False):
    log_msg = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] BANLANDI: {ip} | Sebep: {reason}\n"
    print(f"\033[91m{log_msg.strip()}\033[0m")
    with open("security_alerts.log", "a", encoding="utf-8") as f:
        f.write(log_msg)
    if is_honeypot:
        with open("honeypot_captures.log", "a", encoding="utf-8") as f:
            f.write(log_msg)


def ban_ip(ip, reason, is_honeypot=False):
    if ip in WHITELIST_IPS:
        return
    with file_lock:
        banned_ips[ip] = time.time() + BAN_DURATION
        save_banned_ips(banned_ips)
    threat_scores[ip] = {"score": 0, "last_updated": time.time()}
    send_alert(ip, reason, is_honeypot)


def add_threat_score(ip, points, reason):
    if ip in WHITELIST_IPS:
        return False
    now = time.time()
    if now - threat_scores[ip]["last_updated"] > SCORE_WINDOW:
        threat_scores[ip]["score"] = 0

    threat_scores[ip]["score"] += points
    threat_scores[ip]["last_updated"] = now
    score = threat_scores[ip]["score"]
    print(
        f"\033[93m[UYARI] {ip} (+{points} Puan | {score}/{BAN_THRESHOLD}) -> {reason}\033[0m"
    )

    if score >= BAN_THRESHOLD:
        ban_ip(ip, f"Tehdit puani siniri ({score}) - {reason}")
        return True
    return False


def is_ip_banned(ip):
    if ip in WHITELIST_IPS:
        return False
    with file_lock:
        if ip in banned_ips:
            if time.time() < banned_ips[ip]:
                return True
            del banned_ips[ip]
            save_banned_ips(banned_ips)
    return False
