#!/bin/bash

# ==========================================
#  SIEM COMPLET - LOGS + CORRELATION
# Firewall + SSH + Auth + Alertes
# ==========================================

APP_DIR="/opt/siem-full"
PYTHON_SCRIPT="$APP_DIR/siem_full.py"

echo " Installation dépendances..."
sudo apt update
sudo apt install -y python3 python3-pip sqlite3 rsyslog

pip3 install pandas requests

sudo mkdir -p $APP_DIR

# ================================
# ACTIVATION LOG FIREWALL
# ================================
echo " Activation logs iptables..."

sudo iptables -N LOGGING 2>/dev/null
sudo iptables -A INPUT -j LOGGING 2>/dev/null

sudo iptables -A LOGGING -m limit --limit 2/min -j LOG --log-prefix "IPTABLES: " --log-level 4 2>/dev/null
sudo iptables -A LOGGING -j DROP 2>/dev/null

# ================================
# BASE SIEM
# ================================
sqlite3 $APP_DIR/siem.db <<EOF
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    source TEXT,
    ip TEXT,
    event_type TEXT,
    detail TEXT
);
EOF

# ================================
# SCRIPT PYTHON SIEM
# ================================
cat <<EOF > $PYTHON_SCRIPT
import sqlite3, re, datetime, requests

DB = "$APP_DIR/siem.db"

LOG_AUTH = "/var/log/auth.log"
LOG_SYS = "/var/log/syslog"

TELEGRAM_TOKEN = "BOT_TOKEN"
CHAT_ID = "CHAT_ID"

def alert(msg):
    try:
        requests.get(f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
                     params={"chat_id": CHAT_ID, "text": msg})
    except:
        pass

def save_event(source, ip, etype, detail):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cur.execute("INSERT INTO events (timestamp, source, ip, event_type, detail) VALUES (?, ?, ?, ?, ?)",
                (now, source, ip, etype, detail))

    conn.commit()
    conn.close()

# =============================
# PARSE SSH + AUTH
# =============================
def parse_auth():
    with open(LOG_AUTH, "r") as f:
        for line in f.readlines()[-200:]:

            # SSH FAIL
            m = re.search(r"Failed password.*from (\\d+\\.\\d+\\.\\d+\\.\\d+)", line)
            if m:
                ip = m.group(1)
                save_event("SSH", ip, "FAILED_LOGIN", line.strip())

            # SSH SUCCESS
            m = re.search(r"Accepted password.*from (\\d+\\.\\d+\\.\\d+\\.\\d+)", line)
            if m:
                ip = m.group(1)
                save_event("SSH", ip, "SUCCESS_LOGIN", line.strip())

            # SUDO
            if "sudo" in line:
                save_event("AUTH", "local", "SUDO_USAGE", line.strip())

# =============================
# PARSE FIREWALL
# =============================
def parse_firewall():
    with open(LOG_SYS, "r") as f:
        for line in f.readlines()[-200:]:

            if "IPTABLES:" in line:
                m = re.search(r"SRC=(\\d+\\.\\d+\\.\\d+\\.\\d+)", line)
                if m:
                    ip = m.group(1)
                    save_event("FIREWALL", ip, "BLOCKED", line.strip())

# =============================
# CORRELATION
# =============================
def correlate():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    #  BRUTE FORCE SSH
    cur.execute("""
    SELECT ip, COUNT(*)
    FROM events
    WHERE event_type='FAILED_LOGIN'
    GROUP BY ip
    HAVING COUNT(*) > 5
    """)

    for ip, count in cur.fetchall():
        alert(f" BRUTE FORCE SSH: {ip} ({count} tentatives)")

    #  IP BLOQUEE + LOGIN
    cur.execute("""
    SELECT DISTINCT e1.ip
    FROM events e1
    JOIN events e2 ON e1.ip = e2.ip
    WHERE e1.event_type='BLOCKED'
    AND e2.event_type='FAILED_LOGIN'
    """)

    for (ip,) in cur.fetchall():
        alert(f" IP suspecte : {ip} (Firewall + SSH)")

    conn.close()

def main():
    parse_auth()
    parse_firewall()
    correlate()

if __name__ == "__main__":
    main()
EOF

# ================================
# CRON EXECUTION
# ================================
(crontab -l 2>/dev/null; echo "* * * * * /usr/bin/python3 $PYTHON_SCRIPT") | crontab -

echo " SIEM FULL ACTIF"
echo " Logs : Firewall + SSH + Auth"
echo " Détection : brute force + IP suspecte"
echo " Alertes Telegram activables"
