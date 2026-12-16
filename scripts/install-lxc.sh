#!/usr/bin/env bash
set -euo pipefail
umask 027
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
cd "$(dirname "$0")/.."
source /root/.cargo/env
cargo test
cargo build --release
apt-get update
apt-get install -y nginx apache2-utils openssl sqlite3 python3 age
ipaddr="$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++)if($i=="src"){print $(i+1);exit}}')"
[[ "$ipaddr" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Cannot detect IPv4"; exit 1; }
id novastaff >/dev/null 2>&1 || useradd --system --home /var/lib/novastaff --shell /usr/sbin/nologin novastaff
install -d -o novastaff -g novastaff -m 0700 /var/lib/novastaff
install -m 0755 target/release/novastaff /usr/local/bin/novastaff
if [[ -f novastaff.db && ! -e /var/lib/novastaff/novastaff.db ]]; then
 echo "Existing prototype database left intact in source directory; migrate separately if needed."
fi
install -d -m 0750 /etc/novastaff
if [[ ! -f /etc/novastaff/users ]]; then
 htpasswd -cB /etc/novastaff/users admin </dev/tty >/dev/tty
fi
chown root:www-data /etc/novastaff /etc/novastaff/users
chmod 0640 /etc/novastaff/users
if [[ ! -e /etc/novastaff/mfa.key ]]; then
 (umask 077; set -o noclobber; openssl rand 32 > /etc/novastaff/mfa.key)
fi
chown root:root /etc/novastaff/mfa.key
chmod 0600 /etc/novastaff/mfa.key
[[ $(stat -c %s /etc/novastaff/mfa.key) == 32 ]] || { echo "Invalid MFA key; restore the original key"; exit 1; }
if [[ ! -f /etc/novastaff/tls.key || ! -f /etc/novastaff/tls.crt ]] || ! openssl x509 -in /etc/novastaff/tls.crt -noout -checkip "$ipaddr" >/dev/null 2>&1; then
 openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 -subj "/CN=$ipaddr" -addext "subjectAltName=IP:$ipaddr" -keyout /etc/novastaff/tls.key -out /etc/novastaff/tls.crt
fi
chmod 0600 /etc/novastaff/tls.key
if [[ ! -e /etc/novastaff/smtp.conf ]]; then
 (umask 077; set -o noclobber; printf '%s\n' 'ENABLED=no' 'HOST=' 'PORT=465' 'FROM=' 'USERNAME=' 'PASSWORD=' > /etc/novastaff/smtp.conf)
fi
chown root:root /etc/novastaff/smtp.conf
chmod 0600 /etc/novastaff/smtp.conf
cat >/etc/systemd/system/novastaff.service <<'UNIT'
[Unit]
Description=NovaStaff local prototype
After=network.target
[Service]
User=novastaff
Group=novastaff
WorkingDirectory=/var/lib/novastaff
LoadCredential=admin:/etc/novastaff/users
LoadCredential=mfa-key:/etc/novastaff/mfa.key
LoadCredential=smtp:/etc/novastaff/smtp.conf
ExecStart=/usr/local/bin/novastaff
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/novastaff
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
port=443
if [[ -f /etc/nginx/sites-available/novastaff ]]; then
 port="$(awk '/listen [0-9]+ ssl;/{print $2;exit}' /etc/nginx/sites-available/novastaff)"
else
 while ss -H -ltn "sport = :$port" | grep -q .; do
  if [[ $port == 443 ]]; then port=8443; else port=$((port+1)); fi
  [[ $port -lt 8500 ]] || exit 1
 done
fi
[[ "$port" =~ ^[0-9]+$ ]] || exit 1
cat >/etc/nginx/sites-available/novastaff <<CONF
server {
 listen $port ssl;
 server_name $ipaddr;
 ssl_certificate /etc/novastaff/tls.crt;
 ssl_certificate_key /etc/novastaff/tls.key;
 ssl_protocols TLSv1.2 TLSv1.3;
 auth_basic off;
 client_max_body_size 6m;
 location / {
  proxy_pass http://127.0.0.1:8080;
  proxy_set_header Host \$http_host;
  proxy_set_header Authorization "";
  add_header Cache-Control "no-store" always;
 }
}
CONF
ln -sfn /etc/nginx/sites-available/novastaff /etc/nginx/sites-enabled/novastaff
nginx -t
install -d -m 0700 /var/backups/novastaff
install -d -o root -g novastaff -m 0750 /var/lib/novastaff-backup-status
install -d -m 0755 /usr/local/lib/novastaff
install -m 0755 scripts/backup.sh scripts/verify-backup.sh scripts/export-backup.sh scripts/verify-encrypted-backup.sh /usr/local/lib/novastaff/
install -m 0644 deploy/novastaff-backup.service deploy/novastaff-backup.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable novastaff nginx
systemctl restart novastaff
systemctl is-active --quiet novastaff
curl --fail --silent http://127.0.0.1:8080/login | grep -q "Welcome back"
[[ "$(curl --silent -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/)" == 303 ]]
systemctl restart nginx
systemctl enable --now novastaff-backup.timer
echo "NovaStaff test gateway: https://$ipaddr:$port/"
echo "Username: admin. Use password you configured. Self-signed certificate; verify before trusting."
echo "Synthetic data only. Native single-admin authentication is enabled; full RBAC and production security are still pending."
