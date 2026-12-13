#!/usr/bin/env bash
# VScan License Service — one-click deploy on a Debian/Ubuntu GCP VM.
#
#   sudo bash deploy.sh
#
# Installs a venv + cryptography, generates the RSA keypair and random
# operator/webhook secrets, installs a systemd service (auto-start on boot),
# and wires an nginx /vscan-license/ subpath. Idempotent: safe to re-run
# (existing keys and secrets are kept).
#
# Optional env overrides:
#   PORT=8800  BASE_PATH=vscan-license  APP_DIR=/opt/vscan-license
#   DATA_DIR=/var/lib/vscan-license  SERVICE=vscan-license
#   NGINX_SITE=/etc/nginx/sites-enabled/apphub   # auto-insert the include here
#   LICENSE_DAYS=365
set -euo pipefail

PORT=${PORT:-8800}
BASE_PATH=${BASE_PATH:-vscan-license}
APP_DIR=${APP_DIR:-/opt/vscan-license}
DATA_DIR=${DATA_DIR:-/var/lib/vscan-license}
SERVICE=${SERVICE:-vscan-license}
LICENSE_DAYS=${LICENSE_DAYS:-365}
SVC_USER=vscan
ENV_FILE="$DATA_DIR/service.env"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "請用 sudo 執行：sudo bash deploy.sh"; exit 1; }

echo "==> 安裝系統相依 (python3, venv, nginx, openssl)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip openssl >/dev/null

echo "==> 建立服務帳號與目錄"
id -u "$SVC_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
mkdir -p "$APP_DIR" "$DATA_DIR"
install -m 644 "$SRC_DIR/license_server.py" "$APP_DIR/license_server.py"

echo "==> 建立 Python venv 並安裝 cryptography"
[ -d "$APP_DIR/venv" ] || python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/venv/bin/pip" install --quiet cryptography

echo "==> 產生 RSA 金鑰（已存在則保留）"
if [ ! -f "$DATA_DIR/license_private.pem" ]; then
    "$APP_DIR/venv/bin/python" "$APP_DIR/license_server.py" --init-keys --data-dir "$DATA_DIR" >/tmp/vscan_init.txt
fi

echo "==> 產生 operator / webhook 密鑰（已存在則保留）"
if [ ! -f "$ENV_FILE" ]; then
    OPERATOR_KEY=$(openssl rand -hex 24)
    WEBHOOK_SECRET=$(openssl rand -hex 24)
    cat > "$ENV_FILE" <<EOF
VSCAN_OPERATOR_KEY=$OPERATOR_KEY
VSCAN_WEBHOOK_SECRET=$WEBHOOK_SECRET
# 綠界 ECPay：到 ECPay 廠商後台 > 系統開發 > 系統介接設定 取得後填入，再 systemctl restart $SERVICE
ECPAY_ENV=prod
ECPAY_MERCHANT_ID=
ECPAY_HASH_KEY=
ECPAY_HASH_IV=
# AIO 動態結帳：服務對外網址（ReturnURL/OrderResultURL 用）、售價、品名
VSCAN_PUBLIC_BASE=https://apphub.center/$BASE_PATH
VSCAN_PRICE=1200
VSCAN_ITEM_NAME=VScan 授權一年
# NVD 代理用的 API key（伺服器端補上，不進用戶端）
VSCAN_NVD_API_KEY=
EOF
fi
chmod 600 "$ENV_FILE"
chown -R "$SVC_USER:$SVC_USER" "$DATA_DIR"
chmod 600 "$DATA_DIR/license_private.pem"

echo "==> 安裝 systemd 服務：$SERVICE"
cat > "/etc/systemd/system/$SERVICE.service" <<EOF
[Unit]
Description=VScan License & Telemetry Service
After=network.target

[Service]
Type=simple
User=$SVC_USER
WorkingDirectory=$DATA_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$APP_DIR/venv/bin/python $APP_DIR/license_server.py \\
    --host 127.0.0.1 --port $PORT --data-dir $DATA_DIR \\
    --base-path $BASE_PATH --license-days $LICENSE_DAYS
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$DATA_DIR
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --quiet "$SERVICE"
systemctl restart "$SERVICE"
sleep 1

echo "==> 健康檢查"
if curl -fsS "http://127.0.0.1:$PORT/$BASE_PATH/health" >/dev/null 2>&1 \
   || curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    echo "   服務已啟動 (127.0.0.1:$PORT)"
else
    echo "   !! 健康檢查失敗，請看： journalctl -u $SERVICE -n 50"
fi

echo "==> 設定 nginx subpath /$BASE_PATH/"
SNIP=/etc/nginx/snippets/$SERVICE.conf
if [ -d /etc/nginx ]; then
    mkdir -p /etc/nginx/snippets
    cat > "$SNIP" <<EOF
location /$BASE_PATH/ {
    proxy_pass http://127.0.0.1:$PORT/;   # 結尾斜線 → 去掉 /$BASE_PATH 前綴
    proxy_set_header Host \$host;
    proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto \$scheme;
}
EOF
    if [ -n "${NGINX_SITE:-}" ] && [ -f "$NGINX_SITE" ]; then
        if ! grep -q "$SERVICE.conf" "$NGINX_SITE"; then
            cp "$NGINX_SITE" "$NGINX_SITE.bak.$(date +%s)"
            # 在含 apphub.center 的 server_name 行後插入 include
            awk -v inc="    include snippets/$SERVICE.conf;" \
                '{print} /server_name[^;]*apphub\.center/ && !done {print inc; done=1}' \
                "$NGINX_SITE" > "$NGINX_SITE.new" && mv "$NGINX_SITE.new" "$NGINX_SITE"
        fi
        if nginx -t 2>/dev/null; then
            systemctl reload nginx
            echo "   已插入 include 並重載 nginx"
        else
            echo "   !! nginx 設定測試失敗，已保留備份；請手動檢查 $NGINX_SITE"
        fi
    else
        echo "   已產生片段：$SNIP"
        echo "   請在你的 apphub.center server 區塊內加入一行： include snippets/$SERVICE.conf;"
        echo "   再執行： nginx -t && systemctl reload nginx"
    fi
else
    echo "   未偵測到 nginx；略過。"
fi

echo
echo "================= 部署完成 ================="
echo "服務網址（subpath）： https://apphub.center/$BASE_PATH"
echo "付款 Webhook 網址　： https://apphub.center/$BASE_PATH/payment/webhook"
echo "統計　　　　　　　　： https://apphub.center/$BASE_PATH/stats  (帶 X-Operator-Key)"
echo
echo "密鑰（請妥善保存，勿外洩）："
grep . "$ENV_FILE" | sed 's/^/   /'
echo
echo "請把下列公鑰貼進 C# 用戶端 Security/License.cs 的 PublicKeyPem，並設 Enforce=true 後重編："
echo "-----"
cat "$DATA_DIR/license_public.pem"
echo "-----"
echo "常用指令： systemctl status $SERVICE ｜ journalctl -u $SERVICE -f"
