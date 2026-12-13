# 模組參考

| 路徑 | 用途 |
|---|---|
| `core/models.py` | Finding / ScanResult / Target / Severity / ScanType / Verification |
| `core/orchestrator.py` | 併發執行各掃描模組，單一出錯不中斷整體 |
| `core/scoring.py` | 風險評分（最嚴重項目定底分 + 數量加權），外網/內網/整體分別計 |
| `scanners/tls_scanner.py` | TLS 協定版本與憑證效期（被動連線） |
| `scanners/http_headers.py` | HTTP 安全標頭（HSTS/CSP/X-Frame-Options…） |
| `scanners/port_scanner.py` | TCP 服務探測 + banner 指紋 |
| `scanners/cve_matcher.py` | 以 CPE 指紋比對漏洞 feed（後處理富化） |
| `scanners/malware_scanner.py` | YARA + ClamAV + VirusTotal 惡意檔/webshell 偵測 |
| `intel/feeds.py` | NVD 2.0 擷取 + 本地快取 + 版本區間比對 |
| `intel/fingerprint.py` | banner/Server 標頭 → CPE（vendor, product, version），可 JSON 擴充 |
| `intel/version.py` | 版本比較（供 CPE 區間比對） |
| `verify/scope.py` | 授權範圍守門員（host/IP/CIDR） |
| `verify/guard.py` | 審核閘門（scope + 核准 + 稽核），主動驗證前把關 |
| `verify/nuclei_runner.py` | 編排 Nuclei（safe-mode，scope + guard） |
| `verify/metasploit_runner.py` | Metasploit **僅 check**（非破壞性，無執行利用路徑） |
| `planner.py` | 依發現提出後續檢查建議（只建議不執行） |
| `dedup.py` | 跨掃描線合併重複發現，保留最高風險/最強驗證 |
| `pipeline.py` | 端到端自動化流程（scan→verify→report） |
| `review.py` | 人工複核處置 + 簽核，產出有效風險 |
| `report/json_report.py` | 正式機讀輸出（其他格式由此渲染） |
| `report/html_report.py` | 中文 HTML 報告 |
| `report/docx_report.py` | Word 報告（python-docx） |
| `report/pdf_report.py` | PDF 報告（reportlab，內嵌 CJK 字型） |
| `report/dashboard.py` | 自包含 HTML 儀表板（內嵌 SVG 圖） |
| `backend/server.py` | 後端 API（agent enroll/poll/results + operator，多租戶） |
| `backend/store.py` | agent / job / 報告 / 複核狀態儲存（可換 DB） |
| `agent/agent.py` | 內網探針（僅對外連線，本地 scope 強制） |
| `update/monitor.py` | GitHub 更新監控（唯讀） |
| `update/llm.py` | 可插拔 LLM（OpenAI 相容 / Ollama） |
| `update/proposer.py` | 更新提案（pending_approval） |
| `update/apply.py` | 核准後才測試+rebuild 的閘門 |

CLI：`python -m vscan.cli`（掃描/報告，`--auto` 全自動）、
`python -m vscan.intel.feeds`（刷新 NVD 快取）、
`python -m vscan.update.cli`（watch / apply）。
