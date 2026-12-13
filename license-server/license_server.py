#!/usr/bin/env python3
"""VScan License & Telemetry Service — standalone, single-file.

One small HTTP service that:
  * issues hardware-bound licenses, signed with an RSA private key the server
    keeps (the desktop app verifies with the matching embedded public key);
  * auto-issues a license after payment — your payment provider calls the
    /payment/webhook endpoint on a successful payment, which records a paid
    entitlement; the app then calls /activate with its HWID to claim it;
  * ingests anonymous usage telemetry and reports aggregated stats.

Design notes
  - One machine per license: an entitlement binds to the first HWID that
    activates it. Re-activating on the SAME machine returns the same license
    (idempotent). A DIFFERENT machine is rejected (prevents sharing). Use
    /admin/rebind to move a license to a new machine.
  - Payment-provider-agnostic: the webhook expects a small normalized JSON and
    is authenticated by a shared secret header. Swap in real provider signature
    verification (ECPay / Stripe / PayPal) in verify_webhook().

Dependencies: cryptography  (pip install cryptography)

Quick start
  python license_server.py --init-keys          # generate keypair, print public key
  python license_server.py --operator-key KEY --webhook-secret SECRET
  # then paste the printed public key into the C# client's License.PublicKeyPem

Endpoints
  GET  /health
  GET  /license/public-key                      -> RSA public key PEM (to embed in client)
  POST /telemetry            {de-identified}     -> ingest one run (public)
  GET  /stats                (X-Operator-Key)    -> aggregated usage stats
  POST /payment/webhook      (X-Webhook-Secret)  -> record paid entitlement
  POST /activate             {hwid, order_id|email} -> {status, license?}
  POST /admin/issue          (X-Operator-Key) {hwid, days?} -> comp license
  POST /admin/rebind         (X-Operator-Key) {order_id, hwid} -> move to new machine
  GET  /admin/orders         (X-Operator-Key)    -> list entitlements
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import threading
import time
import urllib.parse
import urllib.request
import uuid
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_WINDOW_30D = 30 * 24 * 3600


# --------------------------------------------------------------------------- #
# License signing — must match the C# client's verification exactly:
# RSA PKCS#1 v1.5 over SHA-256 of the UTF-8 bytes of  "<hwid>|<expiry>".
# --------------------------------------------------------------------------- #
class Signer:
    def __init__(self, private_key):
        self._key = private_key

    @classmethod
    def load(cls, path: str) -> "Signer":
        with open(path, "rb") as fh:
            key = serialization.load_pem_private_key(fh.read(), password=None)
        return cls(key)

    def sign_license(self, hwid: str, expiry: str) -> dict:
        payload = f"{hwid}|{expiry}".encode("utf-8")
        sig = self._key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
        return {"hwid": hwid, "expiry": expiry,
                "signature": base64.b64encode(sig).decode("ascii")}


def generate_keys(priv_path: str, pub_path: str) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    os.makedirs(os.path.dirname(priv_path) or ".", exist_ok=True)
    with open(priv_path, "wb") as fh:
        fh.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    os.chmod(priv_path, 0o600)
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    with open(pub_path, "w", encoding="ascii") as fh:
        fh.write(pub_pem)
    return pub_pem


# --------------------------------------------------------------------------- #
# Entitlement (order) store — JSON-persisted, thread-safe.
# order_id -> {email, status, plan_days, created, paid_at, hwid, license, consumed}
# --------------------------------------------------------------------------- #
class OrderStore:
    def __init__(self, path: str):
        self._path = path
        self._lock = threading.Lock()
        self._orders: dict[str, dict] = {}
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    self._orders = json.load(fh)
            except (OSError, json.JSONDecodeError):
                self._orders = {}

    def _save(self):
        try:
            tmp = self._path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self._orders, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, self._path)
        except OSError:
            pass

    def record_payment(self, order_id: str, email: str, plan_days: int,
                       trade_no: str | None = None) -> dict:
        with self._lock:
            o = self._orders.get(order_id, {})
            o.update(email=(email or o.get("email", "")).lower().strip(),
                     status="paid", plan_days=plan_days,
                     paid_at=o.get("paid_at") or time.time(),
                     created=o.get("created") or time.time())
            if trade_no:
                o["trade_no"] = str(trade_no)
            o.setdefault("hwid", None)
            o.setdefault("license", None)
            o.setdefault("consumed", False)
            self._orders[order_id] = o
            self._save()
            return dict(o, order_id=order_id)

    def create_pending(self, order_id: str, hwid: str, plan_days: int):
        with self._lock:
            self._orders[order_id] = {
                "status": "pending", "hwid": hwid, "plan_days": plan_days,
                "license": None, "consumed": False, "created": time.time(),
            }
            self._save()

    def get(self, order_id: str) -> dict | None:
        with self._lock:
            return self._orders.get(order_id)

    def find_by_hwid(self, hwid: str) -> tuple[str, dict] | None:
        """A license already bound to this machine (for post-payment polling)."""
        with self._lock:
            for oid, o in self._orders.items():
                if o.get("consumed") and o.get("license") and o.get("hwid") == hwid:
                    return oid, o
            return None

    def find_claimable(self, order_id: str | None, email: str | None) -> tuple[str, dict] | None:
        """Return (order_id, order) for a paid entitlement claimable now.
        order_id matches the merchant order number OR the ECPay trade number."""
        with self._lock:
            if order_id:
                o = self._orders.get(order_id)
                if o is None:
                    for oid, cand in self._orders.items():
                        if str(cand.get("trade_no", "")) == order_id:
                            o, order_id = cand, oid
                            break
                if o is not None:
                    return (order_id, o) if o.get("status") == "paid" else None
            if email:
                email = email.lower().strip()
                # prefer one already bound to a hwid (idempotent re-activation),
                # else the oldest paid & unconsumed one for this email.
                paid = [(oid, o) for oid, o in self._orders.items()
                        if o.get("status") == "paid" and o.get("email") == email]
                bound = [p for p in paid if p[1].get("consumed")]
                unclaimed = [p for p in paid if not p[1].get("consumed")]
                unclaimed.sort(key=lambda p: p[1].get("paid_at", 0))
                return (bound + unclaimed or [None])[0]
            return None

    def bind_and_set_license(self, order_id: str, hwid: str, license_obj: dict):
        with self._lock:
            o = self._orders[order_id]
            o["hwid"] = hwid
            o["license"] = license_obj
            o["consumed"] = True
            o["activated_at"] = time.time()
            self._save()

    def rebind(self, order_id: str, hwid: str) -> bool:
        with self._lock:
            o = self._orders.get(order_id)
            if not o:
                return False
            o["hwid"] = hwid
            o["license"] = None      # force re-issue for the new machine
            o["consumed"] = False
            self._save()
            return True

    def list(self) -> list[dict]:
        with self._lock:
            return [dict(o, order_id=oid,
                         license=("issued" if o.get("license") else None))
                    for oid, o in self._orders.items()]


# --------------------------------------------------------------------------- #
# Telemetry store (same aggregation as the SaaS backend).
# --------------------------------------------------------------------------- #
class TelemetryStore:
    def __init__(self, path: str):
        self._path = path
        self._lock = threading.Lock()
        self._installs: dict[str, dict] = {}
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    self._installs = json.load(fh)
            except (OSError, json.JSONDecodeError):
                self._installs = {}

    def _save(self):
        try:
            tmp = self._path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self._installs, fh)
            os.replace(tmp, self._path)
        except OSError:
            pass

    def ingest(self, rec: dict) -> bool:
        iid = str(rec.get("install_id") or "").strip()
        if not iid or len(iid) > 64:
            return False
        now = time.time()
        with self._lock:
            cur = self._installs.get(iid, {"first_seen": now, "runs": 0})
            cur.update(region=str(rec.get("region") or "??")[:8],
                       version=str(rec.get("app_version") or "?")[:24],
                       os=str(rec.get("os") or "?")[:80],
                       last_seen=now)
            cur["runs"] = int(cur.get("runs", 0)) + 1
            self._installs[iid] = cur
            self._save()
        return True

    def stats(self) -> dict:
        now = time.time()
        with self._lock:
            by_region, by_version = Counter(), Counter()
            active = runs = 0
            for v in self._installs.values():
                by_region[v.get("region", "??")] += 1
                by_version[v.get("version", "?")] += 1
                runs += int(v.get("runs", 0))
                if now - float(v.get("last_seen", 0)) <= _WINDOW_30D:
                    active += 1
            return {"total_installs": len(self._installs), "active_30d": active,
                    "total_runs": runs, "by_region": dict(by_region.most_common()),
                    "by_version": dict(by_version.most_common())}


# --------------------------------------------------------------------------- #
# Payment webhook verification + normalization.
# Default: shared-secret header. Replace with provider signature checks.
# --------------------------------------------------------------------------- #
def verify_webhook(headers, raw_body: bytes, secret: str) -> bool:
    # Default: require X-Webhook-Secret to equal the configured secret.
    # ECPay:  verify CheckMacValue over the posted fields.
    # Stripe: verify the Stripe-Signature header (HMAC-SHA256 of timestamp.body).
    # PayPal: verify via the webhook-signature verification API.
    presented = headers.get("X-Webhook-Secret", "")
    return bool(secret) and hmac.compare_digest(presented, secret)


def normalize_webhook(data: dict, default_days: int) -> tuple[str, str, int] | None:
    """Return (order_id, email, plan_days) from a payment-success payload.
    Expected normalized shape (map your provider's fields to these, or adapt):
       {"order_id": "...", "email": "...", "status": "paid", "plan_days": 365}
    Only 'paid'/'success'/'completed' statuses are accepted."""
    status = str(data.get("status", "")).lower()
    if status not in ("paid", "success", "completed", "trade_success"):
        return None
    order_id = str(data.get("order_id") or data.get("merchant_trade_no")
                   or data.get("id") or uuid.uuid4().hex)
    email = str(data.get("email") or data.get("customer_email") or "")
    try:
        days = int(data.get("plan_days") or default_days)
    except (TypeError, ValueError):
        days = default_days
    return order_id, email, days


# --------------------------------------------------------------------------- #
# ECPay (綠界) background-notify verification.
# Recomputes CheckMacValue (SHA256) and compares; RtnCode == "1" means paid.
# --------------------------------------------------------------------------- #
def ecpay_check_mac(params: dict, hashkey: str, hashiv: str) -> str:
    items = sorted(((k, v) for k, v in params.items() if k != "CheckMacValue"),
                   key=lambda kv: kv[0].lower())
    raw = (f"HashKey={hashkey}&"
           + "&".join(f"{k}={v}" for k, v in items)
           + f"&HashIV={hashiv}")
    enc = urllib.parse.quote_plus(raw).lower()
    # Reconcile with .NET HttpUtility.UrlEncode's unreserved set.
    for a, b in (("%2d", "-"), ("%5f", "_"), ("%2e", "."),
                 ("%21", "!"), ("%2a", "*"), ("%28", "("), ("%29", ")")):
        enc = enc.replace(a, b)
    return hashlib.sha256(enc.encode("utf-8")).hexdigest().upper()


def ecpay_verify(params: dict, hashkey: str, hashiv: str) -> bool:
    presented = str(params.get("CheckMacValue", "")).upper()
    if not presented or not hashkey or not hashiv:
        return False
    return hmac.compare_digest(presented, ecpay_check_mac(params, hashkey, hashiv))


def ecpay_aio_url(env: str) -> str:
    host = "payment-stage.ecpay.com.tw" if env != "prod" else "payment.ecpay.com.tw"
    return f"https://{host}/Cashier/AioCheckOut/V5"


def build_aio_form(cfg: dict, hwid: str, merchant_trade_no: str) -> str:
    """Return an auto-submitting HTML form that POSTs a new order to ECPay AIO,
    carrying CustomField1 = HWID and our ReturnURL (background notify)."""
    import html as _html
    base = cfg["public_base"].rstrip("/")
    now_tw = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(time.time() + 8 * 3600))
    params = {
        "MerchantID": cfg["merchant_id"],
        "MerchantTradeNo": merchant_trade_no,
        "MerchantTradeDate": now_tw,
        "PaymentType": "aio",
        "TotalAmount": str(int(cfg["price"])),
        "TradeDesc": cfg["trade_desc"],
        "ItemName": cfg["item_name"],
        "ReturnURL": base + "/payment/webhook",
        "OrderResultURL": base + "/paid",
        "ChoosePayment": "ALL",
        "EncryptType": "1",
        "CustomField1": hwid,
        "NeedExtraPaidInfo": "N",
    }
    params["CheckMacValue"] = ecpay_check_mac(params, cfg["hashkey"], cfg["hashiv"])
    inputs = "\n".join(
        f'<input type="hidden" name="{_html.escape(k)}" value="{_html.escape(str(v))}">'
        for k, v in params.items())
    action = ecpay_aio_url(cfg.get("env", "prod"))
    return (f'<!doctype html><html><head><meta charset="utf-8"><title>前往付款…</title></head>'
            f'<body onload="document.forms[0].submit()">'
            f'<p style="font-family:sans-serif">正在前往綠界付款頁，請稍候…</p>'
            f'<form method="post" action="{action}">{inputs}'
            f'<noscript><button type="submit">前往付款</button></noscript>'
            f'</form></body></html>')


# --------------------------------------------------------------------------- #
# NVD proxy — forwards client queries to NVD adding the server-side API key,
# so the key never ships in the desktop app. Whitelists params (not an open
# proxy) and enforces a global min-interval to respect NVD rate limits.
# --------------------------------------------------------------------------- #
_NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_NVD_ALLOWED = {"keywordSearch", "virtualMatchString", "cpeName",
                "resultsPerPage", "startIndex", "cvssV3Severity", "cveId"}
_nvd_lock = threading.Lock()
_nvd_last = [0.0]


def nvd_fetch(query: str, api_key: str, min_interval: float = 0.7) -> bytes:
    parsed = urllib.parse.parse_qs(query)
    q = {k: v[0] for k, v in parsed.items() if k in _NVD_ALLOWED and v}
    url = _NVD_BASE + ("?" + urllib.parse.urlencode(q) if q else "")
    req = urllib.request.Request(url, headers={"User-Agent": "VScanLicense-NVDProxy/1.0"})
    if api_key:
        req.add_header("apiKey", api_key)
    with _nvd_lock:  # 全域節流，避免多用戶端把伺服器 IP 打到被 NVD 限速
        dt = time.time() - _nvd_last[0]
        if dt < min_interval:
            time.sleep(min_interval - dt)
        _nvd_last[0] = time.time()
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def _expiry(days: int, paid_at: float | None = None) -> str:
    base = paid_at or time.time()
    return time.strftime("%Y-%m-%d", time.gmtime(base + days * 86400))


# --------------------------------------------------------------------------- #
# HTTP handler.
# --------------------------------------------------------------------------- #
def make_handler(signer, pub_pem, orders: OrderStore, telemetry: TelemetryStore,
                 operator_key: str, webhook_secret: str, default_days: int,
                 base_path: str = "", ecpay: dict | None = None, nvd_api_key: str = ""):
    base_path = "/" + base_path.strip("/") if base_path.strip("/") else ""
    ecpay = ecpay or {}

    class H(BaseHTTPRequestHandler):
        server_version = "VScanLicense/1.0"

        def log_message(self, *a):
            pass

        def _norm(self):
            """Drop any query string and the configured subpath prefix, so routing
            works whether or not the reverse proxy strips the mount prefix.
            The query string is preserved on self.rawquery for handlers that need it."""
            full = self.path
            self.rawquery = full.split("?", 1)[1] if "?" in full else ""
            path = full.split("?", 1)[0]
            if base_path and path.startswith(base_path):
                path = path[len(base_path):] or "/"
            self.path = path

        def _json(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _raw(self) -> bytes:
            n = int(self.headers.get("Content-Length", 0) or 0)
            return self.rfile.read(n) if n else b""

        def _text(self, code, body: str):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> dict:
            try:
                return json.loads(self._raw().decode("utf-8")) if self.headers.get("Content-Length") else {}
            except (json.JSONDecodeError, UnicodeDecodeError):
                return {}

        def _is_operator(self) -> bool:
            return bool(operator_key) and hmac.compare_digest(
                self.headers.get("X-Operator-Key", ""), operator_key)

        def do_GET(self):
            self._norm()
            if self.path == "/nvd":
                return self._nvd()
            if self.path == "/checkout":
                return self._checkout()
            if self.path == "/paid":
                return self._paid()
            if self.path == "/health":
                return self._json(200, {"ok": True, "service": "vscan-license"})
            if self.path == "/license/public-key":
                body = pub_pem.encode("ascii")
                self.send_response(200)
                self.send_header("Content-Type", "application/x-pem-file")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                return self.wfile.write(body)
            if self.path in ("/stats", "/admin/orders"):
                if not self._is_operator():
                    return self._json(401, {"error": "unauthorized"})
                return self._json(200, telemetry.stats() if self.path == "/stats"
                                  else {"orders": orders.list()})
            self._json(404, {"error": "not found"})

        def do_POST(self):
            self._norm()
            if self.path == "/paid":            # ECPay posts the result here
                return self._paid()
            if self.path == "/telemetry":
                return self._json(200, {"ok": telemetry.ingest(self._body())})
            if self.path == "/payment/webhook":
                return self._webhook()
            if self.path == "/activate":
                return self._activate()
            if self.path == "/admin/issue":
                return self._admin_issue()
            if self.path == "/admin/rebind":
                return self._admin_rebind()
            self._json(404, {"error": "not found"})

        # NVD 代理：轉發查詢並在伺服器端補上 API key（key 不進用戶端）。
        def _nvd(self):
            try:
                data = nvd_fetch(getattr(self, "rawquery", ""), nvd_api_key)
            except Exception:
                return self._json(502, {"error": "nvd upstream error"})
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        # AIO: build an order for this machine and hand ECPay an auto-submit form.
        def _checkout(self):
            if not (ecpay.get("merchant_id") and ecpay.get("hashkey") and ecpay.get("hashiv")):
                return self._text(503, "ECPay 未設定（請填 MerchantID/HashKey/HashIV）。")
            q = urllib.parse.parse_qs(getattr(self, "rawquery", ""))
            hwid = (q.get("hwid", [""])[0] or "").strip().lower()
            if len(hwid) != 64:
                return self._text(400, "invalid hwid")
            mtn = "VS" + uuid.uuid4().hex[:18]          # <=20, alphanumeric
            orders.create_pending(mtn, hwid, default_days)
            cfg = dict(ecpay, public_base=ecpay.get("public_base", ""),
                       price=ecpay.get("price", 0), item_name=ecpay.get("item_name", "VScan"),
                       trade_desc=ecpay.get("trade_desc", "VScan License"))
            html_form = build_aio_form(cfg, hwid, mtn)
            data = html_form.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _paid(self):
            body = ("<!doctype html><html><head><meta charset='utf-8'><title>付款完成</title></head>"
                    "<body style='font-family:sans-serif;text-align:center;margin-top:60px'>"
                    "<h2>付款完成</h2><p>請回到 VScan 應用程式，按「我已付款，啟用」即可啟用授權。</p>"
                    "<p>本頁可關閉。</p></body></html>").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        # paid -> record entitlement. Two shapes:
        #   * ECPay background notify: form-urlencoded with CheckMacValue -> "1|OK"
        #   * generic JSON (shared-secret header) for testing/other providers
        def _webhook(self):
            raw = self._raw()
            ctype = self.headers.get("Content-Type", "")
            if "x-www-form-urlencoded" in ctype or b"CheckMacValue=" in raw:
                return self._webhook_ecpay(raw)
            if not verify_webhook(self.headers, raw, webhook_secret):
                return self._json(401, {"error": "bad webhook signature"})
            try:
                data = json.loads(raw.decode("utf-8")) if raw else {}
            except (json.JSONDecodeError, UnicodeDecodeError):
                return self._json(400, {"error": "bad json"})
            norm = normalize_webhook(data, default_days)
            if not norm:
                return self._json(200, {"ok": True, "ignored": "not a paid event"})
            order_id, email, days = norm
            rec = orders.record_payment(order_id, email, days)
            return self._json(200, {"ok": True, "order_id": order_id,
                                    "email": rec["email"]})

        def _webhook_ecpay(self, raw: bytes):
            # ECPay expects a plain-text "1|OK" body on success so it stops retrying.
            params = {k: v[0] for k, v in
                      urllib.parse.parse_qs(raw.decode("utf-8", "replace")).items()}
            if not ecpay_verify(params, ecpay.get("hashkey", ""), ecpay.get("hashiv", "")):
                return self._text(400, "0|CheckMacValue error")
            if str(params.get("RtnCode", "")) != "1":
                return self._text(200, "1|OK")  # ack non-success events; don't record
            order_id = str(params.get("MerchantTradeNo") or params.get("TradeNo") or uuid.uuid4().hex)
            trade_no = str(params.get("TradeNo", ""))
            days = default_days
            orders.record_payment(order_id, "", days, trade_no=trade_no)
            # Auto-bind to the machine: prefer the HWID stored at /checkout, else
            # the CustomField1 the AIO order carried.
            o = orders.get(order_id) or {}
            hwid = str(o.get("hwid") or params.get("CustomField1", "")).strip().lower()
            if len(hwid) == 64 and not o.get("consumed"):
                expiry = _expiry(int(o.get("plan_days", days)), o.get("paid_at"))
                orders.bind_and_set_license(order_id, hwid, signer.sign_license(hwid, expiry))
            return self._text(200, "1|OK")

        # app claims its license after payment
        def _activate(self):
            data = self._body()
            hwid = str(data.get("hwid", "")).strip().lower()
            if not hwid or len(hwid) != 64:
                return self._json(400, {"error": "invalid hwid"})

            # AIO poll: no order/email — the webhook already bound a license to this machine.
            if not data.get("order_id") and not data.get("email"):
                bound = orders.find_by_hwid(hwid)
                if bound:
                    return self._json(200, {"status": "ok", "license": bound[1]["license"]})
                return self._json(404, {"status": "pending",
                                        "message": "尚未收到付款完成通知，請稍候再試（約數秒）。"})

            found = orders.find_claimable(data.get("order_id"), data.get("email"))
            if not found:
                return self._json(404, {"status": "not_found",
                                        "message": "查無已付款的授權（請確認 email／訂單編號，或付款是否完成）。"})
            order_id, o = found

            if o.get("consumed") and o.get("hwid"):
                if o["hwid"] == hwid and o.get("license"):
                    return self._json(200, {"status": "ok", "license": o["license"]})
                return self._json(409, {"status": "machine_mismatch",
                                        "message": "此授權已綁定其他機器。如需更換機器請聯絡供應商。"})

            expiry = _expiry(int(o.get("plan_days", default_days)), o.get("paid_at"))
            lic = signer.sign_license(hwid, expiry)
            orders.bind_and_set_license(order_id, hwid, lic)
            return self._json(200, {"status": "ok", "license": lic})

        def _admin_issue(self):
            if not self._is_operator():
                return self._json(401, {"error": "unauthorized"})
            data = self._body()
            hwid = str(data.get("hwid", "")).strip().lower()
            if len(hwid) != 64:
                return self._json(400, {"error": "invalid hwid"})
            days = int(data.get("days", default_days))
            lic = signer.sign_license(hwid, _expiry(days))
            oid = "comp-" + uuid.uuid4().hex[:12]
            orders.record_payment(oid, data.get("email", ""), days)
            orders.bind_and_set_license(oid, hwid, lic)
            return self._json(200, {"status": "ok", "order_id": oid, "license": lic})

        def _admin_rebind(self):
            if not self._is_operator():
                return self._json(401, {"error": "unauthorized"})
            data = self._body()
            ok = orders.rebind(str(data.get("order_id", "")), str(data.get("hwid", "")).strip().lower())
            return self._json(200 if ok else 404, {"ok": ok})

    return H


def build_server(args) -> ThreadingHTTPServer:
    os.makedirs(args.data_dir, exist_ok=True)
    priv = args.private_key or os.path.join(args.data_dir, "license_private.pem")
    pub = args.public_key or os.path.join(args.data_dir, "license_public.pem")
    if not os.path.exists(priv):
        raise SystemExit(f"private key not found: {priv}\nRun with --init-keys first.")
    signer = Signer.load(priv)
    with open(pub, encoding="ascii") as fh:
        pub_pem = fh.read()
    orders = OrderStore(os.path.join(args.data_dir, "orders.json"))
    telemetry = TelemetryStore(os.path.join(args.data_dir, "telemetry.json"))
    ecpay = {"merchant_id": args.ecpay_merchant, "env": args.ecpay_env,
             "hashkey": args.ecpay_hashkey, "hashiv": args.ecpay_hashiv,
             "public_base": args.public_base, "price": args.price,
             "item_name": args.item_name, "trade_desc": args.trade_desc}
    handler = make_handler(signer, pub_pem, orders, telemetry,
                           args.operator_key, args.webhook_secret, args.license_days,
                           base_path=args.base_path, ecpay=ecpay,
                           nvd_api_key=args.nvd_api_key)
    return ThreadingHTTPServer((args.host, args.port), handler)


def main():
    p = argparse.ArgumentParser(description="VScan License & Telemetry Service")
    p.add_argument("--host", default=os.environ.get("VSCAN_HOST", "0.0.0.0"))
    p.add_argument("--port", type=int, default=int(os.environ.get("VSCAN_PORT", "8800")))
    p.add_argument("--data-dir", default=os.environ.get("VSCAN_DATA_DIR", "./vscan-license-data"))
    p.add_argument("--private-key", default=os.environ.get("VSCAN_PRIVATE_KEY"))
    p.add_argument("--public-key", default=os.environ.get("VSCAN_PUBLIC_KEY"))
    p.add_argument("--operator-key", default=os.environ.get("VSCAN_OPERATOR_KEY", ""))
    p.add_argument("--webhook-secret", default=os.environ.get("VSCAN_WEBHOOK_SECRET", ""))
    p.add_argument("--license-days", type=int, default=int(os.environ.get("VSCAN_LICENSE_DAYS", "365")))
    p.add_argument("--base-path", default=os.environ.get("VSCAN_BASE_PATH", ""),
                   help="subpath mount prefix, e.g. vscan-license (optional; tolerated if proxy strips it)")
    def _env(*names, default=""):
        for n in names:
            v = os.environ.get(n)
            if v:
                return v
        return default
    # Accept both VSCAN_ECPAY_* and plain ECPAY_* env names.
    p.add_argument("--ecpay-merchant",
                   default=_env("VSCAN_ECPAY_MERCHANT_ID", "ECPAY_MERCHANT_ID"))
    p.add_argument("--ecpay-hashkey",
                   default=_env("VSCAN_ECPAY_HASHKEY", "ECPAY_HASH_KEY", "ECPAY_HASHKEY"))
    p.add_argument("--ecpay-hashiv",
                   default=_env("VSCAN_ECPAY_HASHIV", "ECPAY_HASH_IV", "ECPAY_HASHIV"))
    p.add_argument("--ecpay-env",
                   default=_env("VSCAN_ECPAY_ENV", "ECPAY_ENV", default="prod"))
    p.add_argument("--public-base",
                   default=_env("VSCAN_PUBLIC_BASE", default="https://apphub.center/vscan-license"),
                   help="public URL of this service (for ECPay ReturnURL/OrderResultURL)")
    p.add_argument("--price", type=int, default=int(_env("VSCAN_PRICE", default="1200")))
    p.add_argument("--item-name", default=_env("VSCAN_ITEM_NAME", default="VScan 授權一年"))
    p.add_argument("--trade-desc", default=_env("VSCAN_TRADE_DESC", default="VScan License"))
    p.add_argument("--nvd-api-key", default=_env("VSCAN_NVD_API_KEY", "NVD_API_KEY"))
    p.add_argument("--init-keys", action="store_true", help="generate RSA keypair and exit")
    args = p.parse_args()

    priv = args.private_key or os.path.join(args.data_dir, "license_private.pem")
    pub = args.public_key or os.path.join(args.data_dir, "license_public.pem")

    if args.init_keys:
        os.makedirs(args.data_dir, exist_ok=True)
        if os.path.exists(priv):
            raise SystemExit(f"refusing to overwrite existing key: {priv}")
        pub_pem = generate_keys(priv, pub)
        print(f"Private key: {priv}\nPublic key:  {pub}\n")
        print("Embed this public key in the C# client (License.PublicKeyPem):\n")
        print(pub_pem)
        return

    if not args.operator_key or not args.webhook_secret:
        print("WARNING: --operator-key and/or --webhook-secret empty; "
              "stats/admin and webhook are effectively disabled until set.")
    srv = build_server(args)
    print(f"VScan license service on {args.host}:{args.port} (data: {args.data_dir})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
