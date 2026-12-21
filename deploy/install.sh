#!/usr/bin/env bash
# Installs the dashboard as a systemd service on a Raspberry Pi (Debian / Raspberry Pi OS).
# The server refreshes the news by itself; the interval is set in the Config tab.
# Run as a NORMAL user (not root):  bash deploy/install.sh
set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_USER="$(whoami)"
PORT="${PORT:-8080}"
ENV_FILE=/etc/cyber-dashboard.env   # secrets (Telegram bot token), readable by root only

if [ "$RUN_USER" = "root" ]; then
  echo "Run this as a normal user (without sudo). It will ask for sudo when needed."; exit 1
fi

echo "==> Creating virtualenv and installing dependencies"
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"

echo "==> Telegram alerts (optional)"
if sudo test -f "$ENV_FILE" && sudo grep -q '^TELEGRAM_BOT_TOKEN=.' "$ENV_FILE"; then
  echo "    keeping the bot token in $ENV_FILE"
else
  TOKEN="${TELEGRAM_BOT_TOKEN:-}"
  if [ -z "$TOKEN" ] && [ -t 0 ]; then
    read -r -s -p "    Telegram bot token from @BotFather (Enter to skip): " TOKEN; echo
  fi
  if [ -n "$TOKEN" ]; then
    printf 'TELEGRAM_BOT_TOKEN=%s\n' "$TOKEN" | sudo tee "$ENV_FILE" >/dev/null
    sudo chmod 600 "$ENV_FILE"
    echo "    saved to $ENV_FILE"
  else
    echo "    skipped (add TELEGRAM_BOT_TOKEN=... to $ENV_FILE later and restart the service)"
  fi
fi
echo "    tip: after linking your chat, add TELEGRAM_ALLOWED_CHATS=<your chat id> to $ENV_FILE"
echo "    (shown in Config -> Telegram alerts) so no other chat can ever link to the bot"
TZ_NOW="$(timedatectl show -p Timezone --value 2>/dev/null || echo unknown)"
echo "    timezone: $TZ_NOW (the daily report is sent after midnight in this zone;"
echo "    change it with: sudo timedatectl set-timezone Europe/Warsaw)"

echo "==> Writing systemd unit (user: $RUN_USER, dir: $APP_DIR, port: $PORT)"
sudo tee /etc/systemd/system/cyber-dashboard.service >/dev/null <<UNIT
[Unit]
Description=Cyber News Dashboard (web server + scheduler)
After=network-online.target
Wants=network-online.target

[Service]
User=$RUN_USER
WorkingDirectory=$APP_DIR
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=-$ENV_FILE
ExecStart=$APP_DIR/.venv/bin/python server.py --port $PORT
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

# Earlier versions used an hourly systemd timer; the server has its own scheduler now.
sudo systemctl disable --now cyber-dashboard-update.timer 2>/dev/null || true
sudo rm -f /etc/systemd/system/cyber-dashboard-update.timer /etc/systemd/system/cyber-dashboard-update.service

echo "==> First build (fetching news, may take a minute)"
"$APP_DIR/.venv/bin/python" "$APP_DIR/cyber_dashboard.py" || echo "(some sources failed - see the Config tab)"

echo "==> Admin account"
if (cd "$APP_DIR" && "$APP_DIR/.venv/bin/python" -c 'import sys, auth, cyber_dashboard as cd; sys.exit(0 if auth.any_password(cd.init_db()) else 1)'); then
  echo "    accounts with passwords exist (change one with: .venv/bin/python server.py --set-password NAME)"
elif [ -t 0 ]; then
  read -r -p "    Admin user name [Default]: " ADMIN
  ADMIN="${ADMIN:-Default}"
  (cd "$APP_DIR" && "$APP_DIR/.venv/bin/python" server.py --set-password "$ADMIN" --admin) || \
    echo "    not set - run later: cd $APP_DIR && .venv/bin/python server.py --set-password $ADMIN --admin"
else
  echo "    no password yet - nobody can log in. Run: cd $APP_DIR && .venv/bin/python server.py --set-password Default"
fi

echo "==> Starting the service"
sudo systemctl daemon-reload
sudo systemctl enable cyber-dashboard.service
sudo systemctl restart cyber-dashboard.service

IP="$(hostname -I | awk '{print $1}')"
echo
echo "Done. Open: http://$IP:$PORT and log in"
echo "Set how often the news refresh in the Config tab."
