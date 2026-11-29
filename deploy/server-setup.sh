#!/usr/bin/env bash
# ProctorX — one-command install on your own Ubuntu server
# (Oracle Cloud Always Free, Google Cloud, AWS, DigitalOcean, Hetzner, a college machine… x86 or ARM).
#
#   curl -fsSL https://raw.githubusercontent.com/YashInfoTech13/AI-Proctoring-/main/deploy/server-setup.sh | sudo bash
#   … or with your own domain (point its DNS A record at this server first):
#   curl -fsSL https://raw.githubusercontent.com/YashInfoTech13/AI-Proctoring-/main/deploy/server-setup.sh | sudo DOMAIN=exams.mycollege.edu bash
#   … or a public demo with sample data (known passwords — never for real exams):
#   curl -fsSL https://raw.githubusercontent.com/YashInfoTech13/AI-Proctoring-/main/deploy/server-setup.sh | sudo DEMO=1 bash
#
# What it does: installs Docker, opens ports 80/443, downloads ProctorX to /opt/proctorx, writes a .env with
# strong random secrets (kept on this server only), and starts the full stack: HTTPS via Caddy + Let's Encrypt,
# the exam server, and a separate sandboxed code runner with no internet access.
# Re-running it updates ProctorX and keeps your data and secrets.
set -euo pipefail
REPO="${REPO:-https://github.com/YashInfoTech13/AI-Proctoring-.git}"
DIR="${DIR:-/opt/proctorx}"
say() { printf '\n\033[1;35m▸ %s\033[0m\n' "$*"; }
[ "$(id -u)" = 0 ] || { echo "Run as root: sudo bash $0"; exit 1; }

say "Installing Docker and git"
if ! command -v docker >/dev/null; then curl -fsSL https://get.docker.com | sh; fi
command -v git >/dev/null || (apt-get update -y && apt-get install -y git)
systemctl enable --now docker

say "Opening ports 80 and 443 on this machine's firewall"
# Oracle's Ubuntu images ship iptables rules that reject everything except SSH.
if command -v iptables >/dev/null; then
  for p in 80 443; do iptables -C INPUT -p tcp --dport $p -j ACCEPT 2>/dev/null || iptables -I INPUT 5 -p tcp --dport $p -j ACCEPT; done
  iptables -C INPUT -p udp --dport 443 -j ACCEPT 2>/dev/null || iptables -I INPUT 5 -p udp --dport 443 -j ACCEPT
  if command -v netfilter-persistent >/dev/null; then netfilter-persistent save || true; elif [ -d /etc/iptables ]; then iptables-save > /etc/iptables/rules.v4 || true; fi
fi
if command -v ufw >/dev/null && ufw status | grep -q active; then ufw allow 80/tcp; ufw allow 443/tcp; ufw allow 443/udp; fi

say "Downloading ProctorX to $DIR"
if [ -d "$DIR/.git" ]; then git -C "$DIR" pull --ff-only; else git clone --depth 1 "$REPO" "$DIR"; fi
cd "$DIR"

rand() { head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
if [ ! -f .env ]; then
  say "Creating .env with fresh secrets"
  IP="$(curl -fsS4 https://api.ipify.org || curl -fsS4 https://ifconfig.me || hostname -I | awk '{print $1}')"
  # No domain yet? sslip.io turns the IP into a hostname, so HTTPS (needed for the camera) works immediately.
  D="${DOMAIN:-$(echo "$IP" | tr . -).sslip.io}"
  SUPER_PW="$(rand 16)9#"
  cp .env.example .env
  sed -i "s|^DOMAIN=.*|DOMAIN=$D|; s|^APP_SECRET=.*|APP_SECRET=$(rand 48)|; s|^RUNNER_TOKEN=.*|RUNNER_TOKEN=$(rand 40)|; s|^SUPER_ADMIN_PASSWORD=.*|SUPER_ADMIN_PASSWORD=$SUPER_PW|; s|^DEMO_MODE=.*|DEMO_MODE=${DEMO:-0}|" .env
  chmod 600 .env
  FIRST=1
fi
D="$(grep '^DOMAIN=' .env | cut -d= -f2)"

say "Building and starting (first build takes 5–10 minutes)"
docker compose up -d --build
docker image prune -f >/dev/null || true

say "Daily database backup at 02:30 (kept 14 days in $DIR/backups)"
C="docker compose -f $DIR/docker-compose.yml"
cat > /etc/cron.d/proctorx-backup <<CRON
30 2 * * * root mkdir -p $DIR/backups && $C exec -T app node --no-warnings scripts/backup.js /data/backups >/dev/null 2>&1 && $C cp app:/data/backups/. $DIR/backups/ >/dev/null 2>&1; $C exec -T app rm -rf /data/backups; find $DIR/backups -name '*.db' -mtime +14 -delete
CRON
chmod 644 /etc/cron.d/proctorx-backup

echo
echo "────────────────────────────────────────────────────────────"
echo " ProctorX is starting at:  https://$D"
echo " (the HTTPS certificate is fetched automatically within a minute)"
if [ "${FIRST:-0}" = 1 ]; then
  if [ "${DEMO:-0}" = 1 ]; then
    echo " DEMO MODE: sign in as owner / Owner@12345 (no college code), or SIT · admin / Admin@12345"
  else
    echo " Platform administrator:  username  owner   (leave college code blank)"
    echo "                          password  $SUPER_PW"
    echo " You will set your own password and authenticator at first sign-in."
    echo " This password is also in $DIR/.env (readable by root only)."
  fi
fi
echo " Update later:  sudo bash $DIR/deploy/server-setup.sh"
echo "────────────────────────────────────────────────────────────"
