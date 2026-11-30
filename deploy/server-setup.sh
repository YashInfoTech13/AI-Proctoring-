#!/usr/bin/env bash
# Exam DivyaDrishti — protected one-command install on your own Ubuntu server (Oracle Cloud Always Free, any VPS, x86 or ARM).
#
#   curl -fsSL https://raw.githubusercontent.com/YashInfoTech13/AI-Proctoring-/main/deploy/server-setup.sh -o px-setup.sh
#   sudo bash px-setup.sh                         # asks for the install password FIRST
#   sudo DOMAIN=exams.mycollege.edu bash px-setup.sh
#   sudo DEMO=1 bash px-setup.sh                  # public demo with sample data (never for real exams)
#
# Nothing is installed on this machine until the install password is verified: the script only downloads the
# encrypted package and a portable Node.js into a temporary folder to check the password.
set -euo pipefail
RAW="${RAW:-https://raw.githubusercontent.com/YashInfoTech13/AI-Proctoring-/main}"
DIR="${DIR:-/opt/proctorx}"
say() { printf '\n\033[1;35m▸ %s\033[0m\n' "$*"; }
[ "$(id -u)" = 0 ] || { echo "Run as root: sudo bash $0"; exit 1; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT; chmod 700 "$TMP"

say "Downloading the encrypted Exam DivyaDrishti package"
curl -fsSL "$RAW/dist/proctorx.pxpkg" -o "$TMP/proctorx.pxpkg"
curl -fsSL "$RAW/dist/SHA256SUMS" -o "$TMP/SHA256SUMS"
curl -fsSL "$RAW/install.js" -o "$TMP/install.js"
(cd "$TMP" && sha256sum -c SHA256SUMS >/dev/null) || { echo "Download is corrupted. Try again."; exit 1; }

# A portable Node.js in the temporary folder, only to check the password (removed afterwards).
case "$(uname -m)" in x86_64) NA=x64;; aarch64|arm64) NA=arm64;; *) echo "Unsupported CPU $(uname -m)"; exit 1;; esac
NV="$(curl -fsSL https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt | grep -o "node-v22[0-9.]*-linux-$NA.tar.xz" | head -1)"
curl -fsSL "https://nodejs.org/dist/latest-v22.x/$NV" -o "$TMP/$NV"
(cd "$TMP" && curl -fsSL https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt | grep " $NV\$" | sha256sum -c - >/dev/null) || { echo "Node.js download failed its checksum."; exit 1; }
tar -xJf "$TMP/$NV" -C "$TMP"; NODE="$TMP/${NV%.tar.xz}/bin/node"

say "This software is protected"
OK=0
for i in 1 2 3; do
  read -r -s -p "Install password: " PXPW < /dev/tty; echo
  if PX_PASSWORD="$PXPW" "$NODE" "$TMP/install.js" --package "$TMP/proctorx.pxpkg" --check >/dev/null 2>&1; then OK=1; break; fi
  echo "Wrong password."; sleep $((i * 2))
done
[ "$OK" = 1 ] || { echo "Too many wrong passwords. Nothing was installed."; exit 2; }
echo "Password accepted."

say "Security updates and basic hardening"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq unattended-upgrades fail2ban >/dev/null || true
dpkg-reconfigure -f noninteractive unattended-upgrades >/dev/null 2>&1 || true
systemctl enable --now fail2ban >/dev/null 2>&1 || true
if [ -f /etc/ssh/sshd_config ]; then   # sign-in with SSH keys only
  sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication no/; s/^#\?PermitRootLogin .*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
fi
# Oracle images can be short of memory during the first build: add 2 GB swap once
if [ ! -f /swapfile ] && [ "$(awk '/MemTotal/{print $2}' /proc/meminfo)" -lt 16000000 ]; then fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile && echo '/swapfile none swap sw 0 0' >> /etc/fstab; fi

say "Installing Docker"
if ! command -v docker >/dev/null; then curl -fsSL https://get.docker.com | sh; fi
systemctl enable --now docker

say "Opening ports 80 and 443 on this machine's firewall"
if command -v iptables >/dev/null; then
  for p in 80 443; do iptables -C INPUT -p tcp --dport $p -j ACCEPT 2>/dev/null || iptables -I INPUT 5 -p tcp --dport $p -j ACCEPT; done
  iptables -C INPUT -p udp --dport 443 -j ACCEPT 2>/dev/null || iptables -I INPUT 5 -p udp --dport 443 -j ACCEPT
  if command -v netfilter-persistent >/dev/null; then netfilter-persistent save || true; elif [ -d /etc/iptables ]; then iptables-save > /etc/iptables/rules.v4 || true; fi
fi
if command -v ufw >/dev/null && ufw status | grep -q active; then ufw allow 80/tcp; ufw allow 443/tcp; ufw allow 443/udp; fi

say "Unpacking Exam DivyaDrishti into $DIR (readable by root only)"
mkdir -p "$DIR"; chmod 750 "$DIR"
PX_PASSWORD="$PXPW" "$NODE" "$TMP/install.js" --package "$TMP/proctorx.pxpkg" --out "$DIR" --yes >/dev/null
unset PXPW
cd "$DIR"

rand() { head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
if [ ! -f .env ]; then
  IP="$(curl -fsS4 https://api.ipify.org || hostname -I | awk '{print $1}')"
  D="${DOMAIN:-$(echo "$IP" | tr . -).sslip.io}"   # no domain yet? sslip.io gives the IP a name so HTTPS works now
  SUPER_PW="$(rand 16)9#"
  cp .env.example .env
  sed -i "s|^DOMAIN=.*|DOMAIN=$D|; s|^APP_SECRET=.*|APP_SECRET=$(rand 48)|; s|^RUNNER_TOKEN=.*|RUNNER_TOKEN=$(rand 40)|; s|^SUPER_ADMIN_PASSWORD=.*|SUPER_ADMIN_PASSWORD=$SUPER_PW|; s|^DEMO_MODE=.*|DEMO_MODE=${DEMO:-0}|" .env
  chmod 600 .env; FIRST=1
  # Optional: an off-site live copy of the database in Neon (paste the connection string; nothing is shown on screen)
  if [ -z "${DATABASE_URL:-}" ] && [ -t 0 -o -e /dev/tty ]; then read -r -s -p "Neon connection string (Enter to skip): " DATABASE_URL < /dev/tty || true; echo; fi
  if [ -n "${DATABASE_URL:-}" ]; then grep -v '^DATABASE_URL=' .env > .env.tmp; printf 'DATABASE_URL=%s\n' "$DATABASE_URL" >> .env.tmp; mv .env.tmp .env; chmod 600 .env; fi
fi
D="$(grep '^DOMAIN=' .env | cut -d= -f2)"

say "Building and starting (first build takes 5–10 minutes)"
docker compose up -d --build
docker image prune -f >/dev/null || true

C="docker compose -f $DIR/docker-compose.yml"
cat > /etc/cron.d/proctorx-backup <<CRON
30 2 * * * root mkdir -p $DIR/backups && $C exec -T app node --no-warnings scripts/backup.js /data/backups >/dev/null 2>&1 && $C cp app:/data/backups/. $DIR/backups/ >/dev/null 2>&1; $C exec -T app rm -rf /data/backups; find $DIR/backups -name '*.db' -mtime +14 -delete
CRON
chmod 644 /etc/cron.d/proctorx-backup

echo
echo "────────────────────────────────────────────────────────────"
echo " Exam DivyaDrishti is starting at:  https://$D"
if [ "${FIRST:-0}" = 1 ]; then
  if [ "${DEMO:-0}" = 1 ]; then echo " DEMO MODE: owner / Owner@12345 (no college code) · SIT · admin / Admin@12345"
  else echo " Platform administrator: owner / $SUPER_PW  (college code blank; also in $DIR/.env)"; fi
fi
echo " Daily backups: $DIR/backups · Update: sudo bash px-setup.sh"
echo "────────────────────────────────────────────────────────────"
