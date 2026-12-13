# VScan — 系統風險評估掃描器（骨架）

防禦性弱點掃描 + 風險評估報告引擎。支援**外網 / 內網**雙視角，輸出 JSON 與中文 HTML 報告（可列印成 PDF）。

> **界線說明**：本專案做「偵測 → 比對 → 惡意檔辨識 → 報告」，屬正當防禦工具。
> 它**不包含、也不應加入**將漏洞武器化的 exploit / PoC 攻擊程式。「驗證型利用」
> 在架構中保留為介接點，由具授權的人工滲透流程處理。

## 架構

```
targets (external / internal)
   ↓
Orchestrator  ── 併發執行各掃描模組，單一模組出錯不中斷整體
   ├── tls          TLS 協定 / 憑證（被動連線）
   ├── http_headers HTTP 安全標頭（HSTS / CSP / X-Frame-Options…）
   ├── ports        TCP 服務探測 + banner 指紋
   └── malware      YARA + ClamAV + VirusTotal（惡意檔 / webshell）
   ↓
cve_matcher.enrich() ── 用 banner 指紋比對漏洞 feed（NVD / N-day）
   ↓
scoring ── 外網 / 內網 / 整體 分別評分（最嚴重項目定底分 + 數量加權）
   ↓
report ── report.json（正式輸出） + report.html（中文報告）
```

每個 finding 都帶 `scan_type`（external/internal）與 `verification`
（掃描發現 / 已驗證），報告中分段呈現、分別評分。

## 執行

```bash
python -m vscan.cli \
  --target https://example.com \        # 外網標的（可重複）
  --internal 10.0.0.5,10.0.0.6:3306 \    # 內網標的（逗號分隔）
  --scope "授權範圍：example.com、10.0.0.0/24" \
  --client "某某公司" \
  --malware-path /mnt/webroot \          # 選用：惡意檔掃描路徑
  --yara-rules rules/webshells.yar \     # 選用：YARA 規則
  --formats json,html,docx,pdf,dashboard \  # 輸出格式
  --out-prefix report
```

核心掃描 / 後端 / agent **只需標準函式庫**。報告匯出（docx/pdf）需 `requirements.txt`
的套件。

## 報告輸出格式

同一份報告資料可輸出五種格式（`report/` 底下各一模組）：

| 格式 | 模組 | 用途 |
|---|---|---|
| JSON | `json_report.py` | 正式機讀輸出，其他格式皆由此渲染 |
| HTML | `html_report.py` | 中文報告，可列印成 PDF |
| Word | `docx_report.py` | `.docx`，含複核欄位（需 python-docx） |
| PDF | `pdf_report.py` | 內嵌 CJK 字型，任何閱讀器都顯示中文（需 reportlab） |
| 儀表板 | `dashboard.py` | 自包含 HTML，內嵌 SVG 圖表，可嵌入 SaaS UI |

PDF 中文字型：自動尋找並內嵌系統上的 CJK TrueType 字型（Noto Sans CJK 等），
找不到才退回非內嵌 CID 字型。可用 `VSCAN_PDF_FONT` 指定字型檔。

## 多租戶與人工複核

- **多租戶隔離**（`backend/store.py` + `server.py`）：agent 的 tenant 由 enroll
  token 決定（非 agent 自稱）；operator key 對應 tenant;所有 operator 讀寫都
  以 tenant 強制隔離，跨租戶一律 403。
- **人工複核 / 簽核**（`review.py`）：每項 finding 可標記處置
  （已確認 / 誤報 / 接受風險 / 已修補），誤報與已修補不計入「有效風險」;
  複核人可對整份報告簽核（通過 / 退回）。各格式報告皆呈現複核狀態。
  後端 endpoints：`/jobs/<id>/disposition`、`/jobs/<id>/signoff`。

## 「結合 0-day / virus db」在這裡的落點

- **N-day（剛揭露漏洞）**：`intel/feeds.py` 的 `VulnFeed`。把 `nvd_api`
  指向 NVD 2.0 API 並實作 `refresh_from_nvd()`，即可在漏洞一公開就比對到
  （修補空窗期）。真正的 0-day 無法下載，不要承諾。
- **未知漏洞探索**：屬 AI agent + fuzzing 範疇，為加值能力，非本骨架範圍。
- **virus db（惡意程式特徵）**：`scanners/malware_scanner.py` 整合 YARA、
  ClamAV、VirusTotal hash 信譽，回答「是否已被植入後門 / webshell」。

## NVD 漏洞快取（N-day 覆蓋）

已實作。先刷新快取，再掃描時掛上：

```bash
# 刷新快取（增量：最近 7 天異動；設 NVD_API_KEY 可大幅提高速率上限）
python -m vscan.intel.feeds --days 7 --out nvd_cache.json
# 或限定關鍵字做小量測試
python -m vscan.intel.feeds --keyword openssh --max-pages 1 --out nvd_cache.json

# 掃描時使用快取做 CVE 比對
python -m vscan.cli --target https://example.com --feed-cache nvd_cache.json --out-prefix report
```

- 支援分頁、速率限制退避、403/429/503 重試、API key（header `apiKey` 或環境變數 `NVD_API_KEY`）。
- CPE 版本區間比對（versionStart/End Including/Excluding），非粗略前綴比對。
- 快取為 JSON，可放 cron 定時刷新；漏洞一公開即可比對到（修補空窗期）。
- 需在環境允許連線 `services.nvd.nist.gov`。

## 驗證層（「是不是真的可利用」— 編排既有框架，非自寫 exploit）

`vscan/verify/` 把成熟框架接成一個 opt-in、受授權範圍控管、safe-mode 的驗證層。
**VScan 不撰寫、不內建任何 exploit 模組**;利用內容來自操作者安裝的框架,在書面授權下執行。

- `scope.py`：授權範圍守門員。未設 scope 或標的不在 host/IP/CIDR 範圍內 → 直接拒絕,
  任何驗證動作都跑不起來。這是守住界線的核心控制。
- `nuclei_runner.py`：編排社群維護的 Nuclei 模板掃描。預設排除破壞性類別
  (`dos / fuzzing / intrusive`)、限速、限時。命中即標為「已驗證」。
- `metasploit_runner.py`：**僅呼叫模組的 `check()`**（非破壞性確認,不投放 payload、
  不執行利用）。程式結構上沒有任何呼叫 `.exploit()` / `.run()` 的路徑。opt-in 且
  受 scope 控管;要做概念驗證由授權人員自行以 Metasploit 手動進行。

```bash
# 啟用 Nuclei 驗證（需先安裝 nuclei）；只會對 --scope-host 範圍內標的執行
python -m vscan.cli --target https://app.example.com \
  --verify-nuclei --scope-host app.example.com --scope-host 10.0.0.0/24 \
  --scope "授權範圍：app.example.com、10.0.0.0/24" --out-prefix report
```

Metasploit check-only 為程式庫介面（`MetasploitRunner` + `CheckJob`），需 msfrpcd 與
`pymetasploit3`,由操作者指定要 check 的模組與範圍。

## CPE 服務指紋（精準比對）

`intel/fingerprint.py`：把 banner / HTTP Server 標頭對應成精確的 CPE
（vendor, product, version），CVE 比對改用 **vendor + product + 版本區間**，
不再是粗略的「首字 + x.y」。

- 內建常見服務指紋（OpenSSH、nginx、Apache、IIS、ProFTPD、vsftpd、Exim、
  OpenSSL、PHP、Tomcat、MySQL/MariaDB、Redis…）。
- 可用 JSON 擴充（recog 風格）：`Fingerprinter(extra_json="fingerprints.json")`，
  每筆 `{name, pattern, vendor, product, version_tpl?, service?}`。
- `cve_matcher` 同時吃 port banner 與 HTTP `Server` 標頭；複合標頭
  （如 `Apache/2.4.41 OpenSSL/1.1.1f PHP/7.4.3`）會拆出多個 CPE 分別比對。
- **vendor 消歧**：同名不同廠商的產品不會誤判。

## 內網 agent（探針）＋ 後端

讓 SaaS 做內網掃描的關鍵：agent 跑在客戶內網，**只對外發連線**（enroll → 輪詢
工作 → 回傳結果），客戶**不必開任何 inbound**。

```
客戶內網                         apphub.center (GCP)
┌─────────────┐   outbound only   ┌──────────────────┐
│ vscan agent │ ───────────────▶  │  vscan backend    │
│ (探針)       │  enroll/poll/post │  job 佇列 + 報告   │
│ 本地掃內網    │ ◀─ jobs (回應)    │  operator API     │
└─────────────┘                   └──────────────────┘
```

- `backend/server.py`：agent endpoints（enroll / poll / results，Bearer token）
  + operator endpoints（建立 job / 取報告，`X-Operator-Key`）。骨架用標準庫
  HTTP server;正式環境跑在 HTTPS 後面並換成 FastAPI + 真資料庫。
- `backend/store.py`：agent / job 佇列 / 報告的執行緒安全儲存（可換成 DB）。
- `agent/agent.py`：探針。每個 job 在本地跑標準掃描（標記 INTERNAL），
  **scope 隨 job 下發、agent 本地再驗一次**（縱深防禦），掃完回傳報告。

啟動後端：
```bash
VSCAN_ENROLL_TOKEN=xxx VSCAN_OPERATOR_KEY=yyy python -m vscan.backend.server --port 8787
```
啟動探針（在客戶內網機器上）：
```python
from vscan.agent.agent import Agent, AgentConfig
Agent(AgentConfig(backend_url="https://apphub.center/vscan-api",
                  enroll_token="xxx", tenant="clientA")).run_forever()
```

安全控制：enroll token 換 agent token（constant-time 比對）、operator key、
scope 雙重強制（後端下發 + agent 本地）、連線皆由內往外。

## 自適應規劃、去重與審核閘門（借鏡 ARTEX 的架構，非其程式碼）

從開源的 ARTEX（LLM 自主滲透系統，AGPL）學到的設計，用 VScan 自己的 Python 重寫，
且**只取偵測導向的部分，不含自主執行攻擊鏈**：

- **自適應規劃器**（`planner.py`）：依 port 掃描發現的服務，提出下一步該做的檢查
  （443 → TLS/標頭/Nuclei；445 → SMB 深入；22 → SSH 版本比對）。只建議不執行；
  建議寫進報告 `meta.planned_followups`。標為 `active` 的項目（如 Nuclei）執行前仍需
  通過 Scope 與審核閘門。
- **審核閘門**（`verify/guard.py`）：借鏡 ARTEX 的 guard/intercept。任何主動驗證動作
  執行前都要通過閘門：先驗 Scope，再問核准人（human-in-the-loop），全程記錄稽核軌跡
  （approved / denied 都留）。預設無核准人即拒絕（安全預設），且 Scope 永遠優先於
  自動核准。`NucleiRunner` 與 `MetasploitRunner` 可帶 `guard=` 參數逐標的把關。
- **發現去重 + 合併**（`dedup.py`）：同一 CVE 在同標的被不同掃描線重複回報時合併為一筆，
  保留最高風險與最強驗證狀態，記錄 `merged_count` 與來源 scanner，產出統一報告。

**不借鏡的部分**：ARTEX 的自主利用鏈（注入 → 取憑證 → 橫向 → 提權）與對線上系統的
主動攻擊。VScan 維持偵測 + 授權驗證 + 人工把關，不武器化。

## 自動化流程（一個指令跑完整條管線）

`pipeline.py` 把整條流程串起來，可排程、可無人值守：

```
掃描 → CVE/N-day 比對 → 規劃後續 → （scope 內經審核閘門）主動驗證 → 去重 → 報告
```

```bash
# 一鍵自動化（scope 內自動核准主動驗證；需裝 nuclei 才會跑主動驗證）
python -m vscan.cli --auto \
  --target https://app.example.com --internal 10.0.0.5 \
  --scope-host app.example.com --scope-host 10.0.0.0/24 \
  --scope "授權：app.example.com、10.0.0.0/24" \
  --formats json,html,pdf --out-prefix report
```

- `--auto` 會對探測到的 Web 服務自動跑 Nuclei 驗證，但**只在 `--scope-host` 範圍內**，
  且每個動作都經審核閘門並寫進報告 `meta.guard_audit`；規劃建議寫進 `meta.planned_followups`。
- 無人值守時用 `auto_approve=True`（scope 內自動核准）；要人工把關改傳 `approver` 回呼
  （程式 API：`vscan.pipeline.automated_scan(...)`）。
- 排程：在 GCP 機器上用 cron 定期跑 `--auto`，搭配 `--feed-cache` 的 NVD 快取，即達成
  「持續、可規模化」的檢測。Scope 為必填——空 scope 不會核准任何主動驗證。

## 更新監控（人在迴路；借鏡 ARTEX 的 selfupdate，但不自動改碼）

`vscan/update/` 監控上游（ARTEX 參考專案、VScan 自己的 repo）有無新 commit／release，
用你選的 LLM 整理成**提案**，**經你核准**才跑測試並 rebuild。

```bash
# 1) 監控並產生提案（唯讀，不做任何變更）
python -m vscan.update.cli watch --repo RuoJi6/ARTEX --repo you/vscan \
    --state .vscan_update_state.json

# 2) 審閱提案後，明確核准才 rebuild（先跑測試，失敗即中止）
python -m vscan.update.cli apply --approve \
    --test "python -m pytest -q" --build "pip install -e ."
```

- **LLM 可插拔**（`vscan/update/llm.py`）：走網路的 OpenAI 相容端點，或本地 Ollama。
  用環境變數設定，模型你自己選（挑一個強的開源模型即可）：
  `VSCAN_LLM_BACKEND=ollama|openai`、`VSCAN_LLM_BASEURL`、`VSCAN_LLM_MODEL`、`VSCAN_LLM_APIKEY`。
  未設定時 `watch` 仍可用，只列變更不摘要。
- **LLM 被限定只提防禦/偵測面的借鏡**，屬攻擊/利用能力的更新會標「不採用（越界）」。
- 排程：在 GCP 機器用 cron 定期跑 `watch` 做監控通知；`apply` 永遠由人手動、帶 `--approve`。

**刻意不做的**：沒有「LLM 自動改寫程式碼 → 自動 rebuild → 自動上線」且無人審核的迴圈。
原因是安全：未審核的自動 rebuild 會危及正式服務，從攻擊型 repo 自動吸收程式碼會越過
VScan「只偵測、不武器化」的界線。守住界線靠的正是「有人看過才套用」。

## 下一步（建議實作順序）

1. SaaS 外殼：多租戶隔離、報告儲存、Word/PDF 匯出、儀表板。
2. 人工複核 / 簽核工作流，與報告中「掃描發現 / 已驗證」標示串接。
3. agent 強化：工作簽章驗證、結果加密、自動更新、健康回報。
4. 指紋庫擴充：匯入 recog 等開源指紋資料，提高涵蓋率。

## 授權

專有軟體，保留所有權利（Proprietary — All rights reserved）。詳見 [LICENSE](LICENSE)。
未經著作權人書面同意，不得使用、重製、修改或散布。
