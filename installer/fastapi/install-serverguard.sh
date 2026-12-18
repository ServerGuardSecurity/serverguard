#!/usr/bin/env bash
# ServerGuard Central API: установка и настройка.
# Запуск: sudo bash install-serverguard.sh
set -euo pipefail

APP_DIR="/opt/serverguard"
AUTH_MODULE="${AUTH_MODULE:-auth_api}"   # файл приложения без .py, где app = FastAPI(...)
SERVICE="serverguard-api"

CONF="/etc/serverguard/database.env"
SSL_DIR="/etc/serverguard/ssl"           # тот же каталог, что использует server.py
OLD_TLS_DIR="/etc/serverguard/tls"       # старый каталог из прежней версии скрипта
SITE="/etc/nginx/sites-available/serverguard"

PUBLIC_PORT=8000                         # порт, который видит клиент
LOCAL_PORT=8001                          # порт uvicorn, только 127.0.0.1

log() { echo "[$(date +%H:%M:%S)] $*"; }
die() { echo "ОШИБКА: $*" >&2; exit 1; }

# ------------------------------------------------------------------ проверки
[[ $EUID -eq 0 ]] || die "Запустите от root: sudo bash $0"
[[ -x "$APP_DIR/venv/bin/uvicorn" ]] || die "Не найден $APP_DIR/venv/bin/uvicorn. Создайте venv и установите зависимости."
[[ -f "$APP_DIR/$AUTH_MODULE.py" ]] || die "Не найден файл $APP_DIR/$AUTH_MODULE.py"
command -v nginx   >/dev/null || die "nginx не установлен: apt install nginx"
command -v openssl >/dev/null || die "openssl не установлен: apt install openssl"
command -v curl    >/dev/null || die "curl не установлен: apt install curl"

# ------------------------------------------------------------------ публичный адрес
HOST="$(curl -4 -fsS https://api.ipify.org)" || die "Не удалось определить публичный IP."
[[ "$HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Некорректный IP: $HOST"
log "Публичный адрес: $HOST"

# ------------------------------------------------------------------ сертификат
# Сертификат создаётся один раз. Его отпечаток сохранён в central_config.dat
# клиента, поэтому при повторном запуске он не пересоздаётся.
mkdir -p "$SSL_DIR"
chmod 700 "$SSL_DIR"

# API работает от отдельного пользователя (его создаёт modules/user_setup.py).
SERVICE_USER=serverguard
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  log "Создаём системного пользователя $SERVICE_USER"
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

if [[ ! -f "$SSL_DIR/serverguard.crt" || ! -f "$SSL_DIR/serverguard.key" ]]; then
  if [[ -f "$OLD_TLS_DIR/serverguard.crt" && -f "$OLD_TLS_DIR/serverguard.key" ]]; then
    log "Переносим существующий сертификат из $OLD_TLS_DIR (отпечаток сохраняется)"
    cp "$OLD_TLS_DIR/serverguard.crt" "$SSL_DIR/serverguard.crt"
    cp "$OLD_TLS_DIR/serverguard.key" "$SSL_DIR/serverguard.key"
  else
    log "Создаём самоподписанный сертификат"
    openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
      -keyout "$SSL_DIR/serverguard.key" \
      -out "$SSL_DIR/serverguard.crt" \
      -subj "/CN=ServerGuard Central API" \
      -addext "subjectAltName=IP:$HOST,IP:127.0.0.1,DNS:localhost" \
      -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
      -addext "extendedKeyUsage=serverAuth"
  fi
fi

chmod 600 "$SSL_DIR/serverguard.key"
chmod 644 "$SSL_DIR/serverguard.crt"
# Закрытый ключ читает только root (nginx); API нужен лишь сам сертификат.
chgrp "$SERVICE_USER" "$SSL_DIR"
chmod 750 "$SSL_DIR"

FINGERPRINT="$(openssl x509 -in "$SSL_DIR/serverguard.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
log "Отпечаток сертификата (SHA-256): $FINGERPRINT"

# ------------------------------------------------------------------ database.env
mkdir -p "$(dirname "$CONF")"
touch "$CONF"
chmod 600 "$CONF"

# Если файл не заканчивается переводом строки, дописываем его, иначе строки склеятся.
if [[ -s "$CONF" && "$(tail -c1 "$CONF")" != "" ]]; then
  echo >> "$CONF"
fi

sed -i '/^SERVERGUARD_PUBLIC_API_URL=/d;/^SERVERGUARD_TLS_CERT_FILE=/d' "$CONF"
cat >> "$CONF" <<EOF
SERVERGUARD_PUBLIC_API_URL=https://$HOST:$PUBLIC_PORT
SERVERGUARD_TLS_CERT_FILE=$SSL_DIR/serverguard.crt
EOF

chgrp "$SERVICE_USER" "$(dirname "$CONF")" "$CONF"
chmod 750 "$(dirname "$CONF")"
chmod 640 "$CONF"

# ------------------------------------------------------------------ nginx
# Внешний HTTPS на порту 8000 -> приложение на 127.0.0.1:8001.
rm -f /etc/nginx/sites-enabled/serverguard-auth-api
cat > "$SITE" <<EOF
limit_req_zone \$binary_remote_addr zone=serverguard_auth:10m rate=30r/m;
limit_req_zone \$binary_remote_addr zone=serverguard_api:10m rate=50r/s;
limit_req_status 429;

server {
    listen $PUBLIC_PORT ssl;
    server_name _;

    ssl_certificate     $SSL_DIR/serverguard.crt;
    ssl_certificate_key $SSL_DIR/serverguard.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    proxy_set_header Host \$host;
    proxy_set_header X-Forwarded-Proto \$scheme;
    # Адрес, который видит nginx. То, что прислал клиент, не передаётся.
    proxy_set_header X-Real-IP \$remote_addr;
    proxy_set_header X-Forwarded-For \$remote_addr;
    proxy_read_timeout 60s;

    location /api/v1/auth/ {
        limit_req zone=serverguard_auth burst=20 nodelay;
        proxy_pass http://127.0.0.1:$LOCAL_PORT;
    }

    location / {
        limit_req zone=serverguard_api burst=100 nodelay;
        proxy_pass http://127.0.0.1:$LOCAL_PORT;
    }
}
EOF

ln -sf "$SITE" /etc/nginx/sites-enabled/serverguard
systemctl enable nginx >/dev/null 2>&1 || true
nginx -t
systemctl reload nginx || systemctl restart nginx

if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow "$PUBLIC_PORT/tcp"
fi

# ------------------------------------------------------------------ служба systemd
LOG_DIR=/var/log/serverguard
mkdir -p "$LOG_DIR"
chown -R "$SERVICE_USER:$SERVICE_USER" "$LOG_DIR"
chmod 750 "$LOG_DIR"

runuser -u "$SERVICE_USER" -- test -r "$APP_DIR/$AUTH_MODULE.py" \
  || die "Пользователь $SERVICE_USER не может читать $APP_DIR. Разрешите чтение: chmod -R a+rX $APP_DIR"

cat > "/etc/systemd/system/$SERVICE.service" <<EOF
[Unit]
Description=ServerGuard Central API
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=$SERVICE_USER
Group=$SERVICE_USER
Environment=PYTHONDONTWRITEBYTECODE=1
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
CapabilityBoundingSet=
ReadWritePaths=$LOG_DIR
WorkingDirectory=$APP_DIR
ExecStart=$APP_DIR/venv/bin/uvicorn $AUTH_MODULE:app --host 127.0.0.1 --port $LOCAL_PORT
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SERVICE"
systemctl restart "$SERVICE"

# ------------------------------------------------------------------ проверка
log "Ожидаем запуск API..."
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:$LOCAL_PORT/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if ! curl -fsSk "https://127.0.0.1:$PUBLIC_PORT/health" >/dev/null; then
  echo
  echo "Health-проверка через nginx не прошла. Логи службы:"
  journalctl -u "$SERVICE" -n 30 --no-pager || true
  die "API не отвечает на https://127.0.0.1:$PUBLIC_PORT/health"
fi

echo
log "Готово."
echo "Адрес API:     https://$HOST:$PUBLIC_PORT"
echo "Отпечаток:     $FINGERPRINT"
echo
echo "В central_config.dat клиента должны быть:"
echo "  api_base_url:       https://$HOST:$PUBLIC_PORT"
echo "  certificate_sha256: ${FINGERPRINT//:/}"