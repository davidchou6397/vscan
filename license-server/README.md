# VScan License & Telemetry Service

Standalone, single-file service (`license_server.py`) that issues hardware-bound
licenses, auto-issues them after payment via a webhook, and ingests anonymous
usage telemetry.

## Why the client endpoint is fixed
The desktop client's service endpoint is hardcoded (not user-editable). But the
real protection is the **RSA signature**: a license is only accepted if it is
signed by *this server's private key* and bound to the machine's HWID. Pointing
the client at a fake server cannot mint a valid license — it only blocks the
person who did it. Keep `license_private.pem` secret; never ship it.

## 一鍵部署（在 GCP VM 上）

```bash
sudo bash deploy.sh
# 若要同時自動改好 nginx（自動插入 include 到你的 apphub 站台設定）：
sudo NGINX_SITE=/etc/nginx/sites-enabled/<你的 apphub 站台檔> bash deploy.sh
```
完成後會印出：服務網址、Webhook 網址、operator/webhook 密鑰，以及要貼進 C# 的公鑰。重跑安全（金鑰與密鑰會保留）。

## Setup
```bash
pip install -r requirements.txt
# 1) generate the keypair (prints the PUBLIC key to embed in the C# client)
python license_server.py --init-keys --data-dir ./data
# 2) run
python license_server.py --data-dir ./data \
    --operator-key "<admin-key>" --webhook-secret "<webhook-secret>" \
    --license-days 365
```
Copy the printed PUBLIC key into the C# client `Security/License.cs`
(`PublicKeyPem`) and set `Enforce = true`; rebuild. Set the client's
`Security/ServiceEndpoints.Base` to this service's public URL.

## Payment → auto-license
1. Your payment page/link collects the buyer's email (and ideally passes an
   `order_id`).
2. On successful payment, your provider calls:
   `POST /payment/webhook` with header `X-Webhook-Secret: <webhook-secret>` and
   JSON `{"order_id":"...","email":"buyer@...","status":"paid","plan_days":365}`.
   (Map your provider's fields / signature check in `verify_webhook` and
   `normalize_webhook` — notes inline for ECPay / Stripe / PayPal.)
3. The app calls `POST /activate {"hwid":"...","email":"buyer@..."}` (or
   `order_id`) and receives the signed license; one machine per license.

## Endpoints
- `GET /health`
- `GET /license/public-key`
- `POST /telemetry` (public, de-identified)
- `GET /stats` (header `X-Operator-Key`)
- `POST /payment/webhook` (header `X-Webhook-Secret`)
- `POST /activate` `{hwid, order_id|email}`
- `POST /admin/issue` (operator) `{hwid, days?}` — comp license
- `POST /admin/rebind` (operator) `{order_id, hwid}` — move to a new machine
- `GET /admin/orders` (operator)

Run behind HTTPS (your GCP LB / reverse proxy) and add rate limiting on
`/telemetry` and `/activate`. Back `orders.json`/`telemetry.json` up (or swap
for a real DB).

## 掛在 apphub.center 子路徑（subpath）

用戶端已固定走 `https://apphub.center/vscan-license`。兩種反向代理接法都支援：

反向代理**有**去前綴（建議）— 伺服器收到的是 `/activate`：
```nginx
location /vscan-license/ {
    proxy_pass http://127.0.0.1:8800/;   # 結尾斜線 → nginx 去掉 /vscan-license 前綴
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```
反向代理**沒**去前綴 — 伺服器收到 `/vscan-license/activate`：此時用 `--base-path`：
```nginx
location /vscan-license/ { proxy_pass http://127.0.0.1:8800; }   # 無結尾斜線
```
```bash
python license_server.py --base-path vscan-license --data-dir ./data \
    --operator-key "<admin-key>" --webhook-secret "<webhook-secret>"
```
`--base-path` 設了也相容前綴已被去掉的情況，兩種都不會壞。

## 綠界 ECPay 收款連結接法

付款連結：`https://p.ecpay.com.tw/301D4C8`

1. ECPay 廠商後台 > 系統開發 > 系統介接設定，取 **MerchantID / HashKey / HashIV**，填進 `service.env` 的 `VSCAN_ECPAY_*`，`systemctl restart vscan-license`。
2. 在該收款連結／廠商後台把 **付款完成的「伺服器端（背景）回傳網址」** 設為：
   `https://apphub.center/vscan-license/payment/webhook`
3. 伺服器會驗證 `CheckMacValue`（SHA256），`RtnCode=1` 即記為已付款，鍵為 `MerchantTradeNo`（並存 `TradeNo`）。回應 `1|OK`。
4. 使用者在 App「啟用授權」輸入綠界付款完成頁顯示的**訂單編號**（`MerchantTradeNo` 或 `TradeNo` 皆可），即綁定本機 HWID 取得授權。

**重要前提**：此流程需要 ECPay 能送**伺服器端背景通知**（帶 `CheckMacValue`）。若此「收款連結」在後台只能設「付款完成導向網址」而**沒有**伺服器背景通知，就無法自動且安全地記帳；此時建議改用 ECPay **AIO 全方位金流**由本服務動態建立訂單（可帶 `CustomField1=HWID` 達成**全自動綁定、免手動輸入訂單編號**）。要不要我接 AIO 動態建單，我需要你確認後台是否有「Server 端背景回傳」這個設定。

> 注意：CheckMacValue 演算法已依 ECPay 規格實作並做過一致性測試，但**實際正確性請用 ECPay 後台的測試付款（模擬支付）送一筆真實背景通知驗證**後再上線。

## ⚠ 改用 ECPay AIO 動態結帳（收款連結無法設背景通知時）

你的「收款連結」後台沒有、也無法編輯伺服器背景通知網址，因此改走 **AIO 全方位金流**：
本服務對每位買家**動態建立訂單**，帶入 `CustomField1 = 本機 HWID` 與背景通知網址，
達成**付款→自動綁定本機→自動發授權**，使用者完全不需輸入訂單編號。

流程：
1. App「啟用授權」按 **前往付款** → 開瀏覽器到
   `…/vscan-license/checkout?hwid=<HWID>`，本服務產生綠界 AIO 表單自動導向付款頁。
2. 付款完成 → 綠界背景通知打到 `…/vscan-license/payment/webhook`（本服務驗 `CheckMacValue`、
   `RtnCode=1` 即記帳並**用該訂單綁定的 HWID 自動簽發授權**）。
3. App 按 **我已付款，啟用**（`POST /activate {hwid}`，免 email／訂單編號）→ 取回已綁定本機的授權。

伺服器需要的設定（`service.env`）：`ECPAY_ENV/MERCHANT_ID/HASH_KEY/HASH_IV`、
`VSCAN_PUBLIC_BASE`（本服務對外網址）、`VSCAN_PRICE`（售價，整數）、`VSCAN_ITEM_NAME`（品名）。

> 建議先用 `ECPAY_ENV=stage` 加測試商店金鑰跑一次全流程，確認 `CheckMacValue` 與自動綁定無誤，再切 `prod`。
