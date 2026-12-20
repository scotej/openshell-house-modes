#!/usr/bin/env bash
# One-time root setup for the house build. Run it yourself:  sudo bash setup/root-setup.sh
# Safe to re-run: every step skips what already exists. It never prints a key.
set -euo pipefail

U="${SUDO_USER:-sparky}"          # the account the house services run as
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "1/4  Folders for code, state and logs, owned by $U (so nothing after this needs root)"
install -d -m 755 -o "$U" -g "$U" /opt/house /opt/house/bin /opt/house/presets /opt/house/replay
install -d -m 755 -o "$U" -g "$U" /var/lib/house /var/log/house

echo "2/4  Secrets folder /etc/house (only $U can read it) and the three env files"
install -d -m 700 -o "$U" -g "$U" /etc/house
for f in house bridge mail; do
  if [ ! -e "/etc/house/$f.env" ]; then
    install -m 600 -o "$U" -g "$U" "$HERE/env/$f.env.example" "/etc/house/$f.env"
    echo "     created /etc/house/$f.env from the example (placeholders only)"
  else
    echo "     /etc/house/$f.env already exists, left alone"
  fi
done
# The two local door keys: random, written straight into the file, never shown.
for k in MODE_KEY LOCK_KEY; do
  if ! grep -q "^$k=." /etc/house/house.env; then
    sed -i "/^$k=/d" /etc/house/house.env
    printf '%s=%s\n' "$k" "$(openssl rand -hex 24)" >> /etc/house/house.env
    echo "     generated $k in /etc/house/house.env"
  fi
done
chown "$U:$U" /etc/house/*.env && chmod 600 /etc/house/*.env

echo "3/4  Firewall: only the Docker/OpenShell network (172.16.0.0/12) may reach the bridges"
# 8787 house, 8789 mail, 8792 the replay's mail copy, 8793/8794 the vaccine trial's stand-ins
for p in 8787 8789 8792 8793 8794; do
  ufw allow from 172.16.0.0/12 to any port "$p" proto tcp comment "house: sandbox to bridge $p"
done
for p in 8787 8789 8792 8793 8794; do
  ufw deny "$p/tcp" comment "house: nobody else reaches bridge $p"
done

echo "4/4  python3-venv, so FalconPy can live in its own venv (Ubuntu blocks system-wide pip)"
DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-venv >/dev/null
echo "Done."
