#!/usr/bin/env bash
# Deploy aplikasi VOLT/Phantom sahaja; tidak memasang atau menukar VPN/firewall.
set -euo pipefail
source_dir="$(cd -- "$(dirname -- "$0")/.." && pwd)"
runtime=python
if command -v node >/dev/null 2>&1 && node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' 2>/dev/null; then
  runtime=node
elif ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3,8))'; then
  echo 'Pasang Node.js >=18 atau Python >=3.8 dahulu.' >&2
  exit 1
fi
if [ "$runtime" != node ]; then
  echo 'AMARAN: enjin rule packet (drop/replace/replay) hanya tersedia pada runtime Node.js >=18. Pasang Node untuk ciri penuh.' >&2
fi
if [ "$#" -gt 0 ] && [ "$1" = --check ]; then
  echo "Source tersedia: $source_dir"
  echo "Runtime tersedia: $runtime"
  command -v systemctl >/dev/null 2>&1 && echo 'systemctl tersedia.' || echo 'systemctl diperlukan pada VPS untuk install service.'
  exit 0
fi
if [ "$(id -u)" -ne 0 ]; then
  echo 'Jalankan installer dengan sudo atau sebagai root.' >&2
  exit 1
fi
command -v systemctl >/dev/null 2>&1 || { echo 'systemd diperlukan.' >&2; exit 1; }
install_dir="$(printenv INSTALL_DIR || printf /opt/phantom)"
case "$install_dir" in
  /opt/phantom|/opt/phantom-*) ;;
  *) echo 'INSTALL_DIR mesti /opt/phantom atau /opt/phantom-NAMA.' >&2; exit 1 ;;
esac
if [[ ! "$install_dir" =~ ^/opt/phantom(-[a-zA-Z0-9_-]+)?$ ]]; then
  echo 'INSTALL_DIR tidak sah.' >&2
  exit 1
fi
id phantom-volt >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin phantom-volt
mkdir -p "$install_dir"
if [ "$source_dir" != "$install_dir" ]; then
  for item in Backend Frontend Wire Udp Login Dashboard Api Server Features tests start.sh README.md SOURCE_MAP.md package.json package-lock.json requirements.txt .env.example; do
    cp -a -- "$source_dir/$item" "$install_dir/"
  done
fi
if [ ! -f "$install_dir/.env" ]; then
  cp -- "$install_dir/.env.example" "$install_dir/.env"
  if command -v openssl >/dev/null 2>&1; then
    api_secret="$(openssl rand -hex 24)"
  elif [ "$runtime" = node ]; then
    api_secret="$(node -e 'console.log(require("crypto").randomBytes(24).toString("hex"))')"
  else
    api_secret="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
  fi
  sed -i "s/^API_SECRET=.*/API_SECRET=$api_secret/" "$install_dir/.env"
fi
chown -R root:phantom-volt "$install_dir"
chmod -R u=rwX,g=rX,o= "$install_dir"
chmod 640 "$install_dir/.env"
runtime_path="$(command -v bash)"
node_path="$(command -v node || true)"
python_path="$(command -v python3 || true)"
service_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
if [ -n "$node_path" ]; then service_path="$(dirname -- "$node_path"):$service_path"; fi
if [ -n "$python_path" ]; then service_path="$(dirname -- "$python_path"):$service_path"; fi
cat > /etc/systemd/system/phantom-volt.service <<UNIT
[Unit]
Description=VOLT / Phantom HTTP and TCP-UDP server
After=network.target

[Service]
Type=simple
User=phantom-volt
Group=phantom-volt
WorkingDirectory=$install_dir
EnvironmentFile=$install_dir/.env
Environment=RUNTIME=$runtime
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=RULES_FILE=/var/lib/phantom-volt/rules.json
StateDirectory=phantom-volt
Environment=PATH=$service_path
ExecStart=$runtime_path $install_dir/start.sh
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
UMask=0027

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable phantom-volt
systemctl restart phantom-volt
systemctl is-active --quiet phantom-volt
echo "Service phantom-volt aktif. Tetapan dan API key: $install_dir/.env"
echo 'Log: journalctl -u phantom-volt -f'
