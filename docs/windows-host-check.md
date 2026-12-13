# VScan Host Check — 本機資安健檢（C# / WPF）

Windows 桌面工具：偵測本機資安狀態、比對線上漏洞、（經你確認）強化本機設定、
在授權範圍內掃描指定主機／網段，並對工具自身做完整性與反注入防護。

原則：**偵測 + 強化 + 留證，不武器化、不暗中監控告發。** 會變更系統的動作一律需你在
確認清單中選擇；掃描別台一律需授權確認。

## 檢查項目（開始檢測）

| 分類 | 檢查 |
|---|---|
| 系統 | 作業系統版本、最近一次更新距今天數 |
| 防火牆 | 網域 / 私人 / 公用三個設定檔是否啟用 |
| 連接埠 | 本機監聽中的 TCP 埠，標示敏感服務（SMB/RDP/Telnet/VNC…） |
| SMB / RDP | SMBv1 是否停用、RDP 是否開啟與 NLA 設定 |
| 帳戶 | UAC 是否啟用、Guest 與內建 Administrator 是否啟用、本機帳戶總覽 |
| 防毒 | Microsoft Defender 即時防護與病毒碼更新狀態 |
| 服務 | 主動探測本機（127.0.0.1）監聽服務的 banner／版本指紋 |
| 軟體 | 列舉已安裝軟體與版本（供線上漏洞比對） |
| 完整性 | 自我注入自檢：可疑模組（未簽章＋非信任路徑）、可疑執行緒（起始位址不在模組內） |

每項給風險等級（嚴重 / 高 / 中 / 低 / 資訊）與建議，算出整體風險分數與評級（規則與 VScan 一致）。

## 按鈕

- **開始檢測**：跑上述本機檢查。
- **掃描網段**：在授權範圍內掃描你輸入的主機／CIDR。**須勾「我已獲授權」才會開始**；
  只做非破壞性 TCP 連線 + banner，CIDR 展開上限 1024 台。未授權掃他人網路可能違法。
- **主動搜尋漏洞**：以已安裝軟體版本比對線上 NVD。keywordSearch 為文字比對，標「需人工確認」。
  無 `NVD_API_KEY` 受速率限制（每項約 6.5 秒，預設前 25 項）。
- **一鍵修復**：修復本機風險設定（防火牆 / SMBv1 / Guest / UAC / RDP-NLA）。**套用前跳確認清單**：
  安全項預設勾、⚠ 項預設不勾；可先建系統還原點，每筆記錄原值。屬系統強化，非攻擊。需系統管理員。
- **查情報**：選項目後開瀏覽器到權威來源（CVE 連 NVD，其餘連搜尋結果）。
- **關於**：版本、`mailto:publicsw7@gmail.com`、檢查更新、開啟稽核紀錄、重設完整性基準。
- **匯出報告**：輸出中文 HTML 報告（可列印成 PDF）。

## 使用條款與稽核

- **首次啟動須同意使用條款／免責聲明**，否則不啟動（`EulaDialog` / `Audit/Eula`）。
- **透明本機稽核**（`Audit/AuditLog`）：工具自身動作記於 `%APPDATA%\VScanHostCheck\audit.log`，
  可自行查核。**不會把任何資料外送給第三方或機構**（理由見 `DISCLAIMER.md`）。

## 自我防護（反注入 / 完整性）

| 機制 | 說明 |
|---|---|
| 相容緩解 | `Hardening/ProcessHardening`：啟動時開 Extension Point Disable + Image Load（禁遠端/低完整性映像、優先 System32）。與 .NET JIT 相容。 |
| 強防護元件 | `VScanGuard/`（NativeAOT，無 JIT）：能開 **ACG**（禁動態可執行記憶體）等 JIT 開不了的緩解；啟動時由主程式背景呼叫，回報疑似就告警。 |
| 自我完整性基準 | `Security/IntegrityBaseline`：對自身 exe/dll 取 SHA-256，用 **TPM 金鑰簽章**、**DPAPI 加密**存 `%APPDATA%`。啟動驗證：簽章驗不過＝基準被竄改；雜湊變了＝程式檔被動過（或你自行更新，可在「關於」重設基準）。 |
| 安全儲存 | `Security/SecureStore`：TPM（CNG Platform Crypto Provider，不可匯出金鑰）＋ DPAPI；TPM 不可用自動退回 DPAPI。 |

> **TPM 的差別**：有 TPM 時，攻擊者改了基準檔也無法重簽（金鑰出不了 TPM）→ 竄改必被抓；
> 無 TPM（退回 DPAPI）時，同一使用者身分的攻擊者仍可能重寫基準。TPM 是實質加分。
>
> 緩解與基準都是**提高門檻**，非牆：admin/SYSTEM 或核心層對手仍可能繞過。
> 真正的「防護」對 .NET 主程式有限（ACG/CIG 會擋 JIT 與未簽模組），故主程式以偵測 + 相容緩解為主，
> 硬擋交給 NativeAOT 的 VScanGuard。

## 建置與執行

需求：Windows 10/11 + .NET 8 SDK。

```powershell
# 主程式（WPF）
dotnet build -c Release
dotnet run -c Release

# 自我防護元件（NativeAOT，需 VS「使用 C++ 的桌面開發」工作負載）
dotnet publish .\VScanGuard\VScanGuard.csproj -c Release -r win-x64
# 把產出的 VScanGuard.exe 放到主程式旁邊，啟動時才會被背景呼叫
```

發佈與**程式碼簽章**（降低 SmartScreen／防毒誤判）見 `publish.ps1` / `sign.ps1` / `PACKAGING.md`。
主程式要求以系統管理員身分執行（`app.manifest`）。

## 專案結構

```
Models/        Severity、CheckResult、OnlineVuln、SoftwareItem（純資料）
Checks/        各檢查 + HostScanner（彙整評分）+ SelfIntegrityCheck（注入自檢）+ WMI/登錄檔輔助
Intel/         NvdClient（線上 CVE）、VulnSearch、UpdateChecker
Net/           NetworkScanner（授權範圍內的網段掃描）
Remediation/   一鍵修復的 fixers + Remediator + 登錄檔/程序寫入輔助
Security/      SecureStore（TPM/DPAPI）、IntegrityBaseline
Hardening/     ProcessHardening（相容緩解）、GuardRunner（呼叫 VScanGuard）
Audit/         AuditLog、Eula
Report/        HtmlReport（中文報告）
VScanGuard/    獨立 NativeAOT 自我防護元件（不納入主程式編譯）
*.xaml(.cs)    WPF 介面：主視窗、關於、修復確認、網段掃描、條款
```

新增檢查：實作 `ICheck`，在 `HostScanner` 清單加一行。

## 界線

偵測、強化、授權範圍內掃描、留本機證據——到此為止。不含注入/利用手法、不暗中監控或
自動告發、不把資料外送機構。送件由人在工具外、基於真憑據與正當程序自行處理（見 `DISCLAIMER.md`）。

## 系統匣常駐與背景監控（v0.2+）

- 程式會常駐 Windows 系統匣（右下角），關閉視窗只縮到系統匣、不結束。
- 背景監控每分鐘檢查一次：新出現的「可疑程序占用連接埠」（未簽章且路徑可疑）與「防毒即時防護／病毒碼」異常，發現時以氣泡通知告警。
- 系統匣右鍵選單：開啟主視窗、立即檢測、背景監控開/關、結束程式。按兩下圖示開啟主視窗。
- 監控為純偵測：不終止程序、不連外；要處理占用請用主視窗「結束程序」。所有告警寫入本機稽核日誌。

## 自動更新與可疑埠自動限流（v0.2+）

### 自動更新
- 預設開啟。啟動 2 分鐘後首次檢查，之後每 24 小時一次（也可從系統匣「立即檢查更新」）。
- 來源：發行**更新來源**的 Releases（最新版）。流程：比對版本 → 下載 zip → 以 `SHA256SUMS.txt` 校驗完整性 → 檢查執行檔簽章 → 詢問使用者是否安裝並重啟。
- 安全閘：發行版「必須」附 SHA256 校驗清單且雜湊相符才繼續；雜湊不符一律中止、不覆蓋任何檔案。未簽章的更新包會明確提示並預設選「否」。
- 實際更新由外部批次腳本在本程式結束後覆蓋安裝目錄並重啟（執行中的 exe 無法自我覆蓋）。
- 要讓更新有東西可抓：打一個 `vX.Y.Z` tag，CI（`release.yml`）會自動 build、打包、產生校驗清單並建立 Release。設定簽章 secret 後會自動簽章。


## 硬體綁定授權與匿名使用統計（v0.2+）

### 硬體指紋（HWID）
- `Security/HardwareId.cs` 以機器 GUID（登錄檔 MachineGuid）＋第一張實體網卡 MAC ＋CPU ProcessorId 計算 SHA-256 指紋；另產生本機匿名安裝識別碼（GUID）。
- 對外只送「雜湊後」指紋，不送原始 MAC／序號。

### 硬體綁定授權（離線）
- `Security/License.cs`：授權檔 `%ProgramData%\VScanHostCheck\license.json`＝`{hwid, expiry, signature}`，由廠商私鑰對「HWID|到期日」簽章，程式以內嵌公鑰驗證，且須與本機 HWID 相符、未過期。
- 預設 **不強制**（`Enforce=false`），開發／自用可直接執行。上線鎖機：於 `License.cs` 填入公鑰並設 `Enforce=true`；未授權硬體會被擋下並顯示 HWID 供申請。

### 匿名使用統計（執行時上傳）
- 每次執行上傳一筆**去識別化**資料：匿名安裝識別碼、雜湊後 HWID、版本、OS、CPU 型號、記憶體、磁碟／網卡數、國家地區碼（取自系統地區／時區，非精確定位）、locale。
- **不**上傳原始 MAC／序號、使用者名稱、檔案或行為；已於使用條款揭露；可從系統匣「檢視上傳內容」查看完整 JSON，或關閉。
- 端點**固定於原始碼**（`Security/ServiceEndpoints.cs`），使用者端不可變更，以免授權方權益受損；授權啟用與統計由同一支獨立服務 `license-server/license_server.py` 提供。

### 伺服器端（Python 後端）
- `POST /telemetry`（公開、無需認證，內容已去識別化）接收並彙總。
- `GET /stats`（需 operator key）回傳：總安裝數、近 30 天活躍數、總執行次數、各區域分布、各版本分布。
- 以 `--telemetry-path telemetry.json` 持久化（正式環境請換真正資料庫並於 LB 加上流量限制）。

## 線上漏洞比對（NVD）— CPE 精準比對 + 本機快取（v0.2+）

- **CPE＋版本比對**：以軟體產品名正規化成 CPE product，連同版本查 NVD 2.0 `virtualMatchString`，再用 CVE 的受影響版本範圍（versionStart/EndIncluding/Excluding）過濾，只回報「版本真的落在受影響範圍」者，大幅減少關鍵字誤判；CPE 查無結果才退回關鍵字，且一樣只保留版本相符者。
- **本機快取**：原始回應存於 `%APPDATA%\VScanHostCheck\nvd-cache`，預設保留 7 天。重複掃描即時、已快取項目離線可用、並減少打 NVD（避開速率限制）。
- **API key**：可在「關於」對話框填入並儲存（存 `%APPDATA%\VScanHostCheck\nvd.key`），或設環境變數 `NVD_API_KEY`；未設時 NVD 限速，查詢間隔約 6.5 秒，設了約 0.7 秒。免費申請：nvd.nist.gov/developers/request-an-api-key。

## NVD 走伺服器代理（API key 不進用戶端）

- 用戶端的線上漏洞查詢改打授權服務的 `…/vscan-license/nvd`（見 `ServiceEndpoints.Nvd`），
  由 `license_server.py` 在伺服器端補上 NVD API key 後轉發給 NVD——**金鑰只在伺服器、不隨程式散布、不進 git**。
- 伺服器端 `/nvd` 會白名單化查詢參數（keywordSearch / virtualMatchString / cpeName / resultsPerPage…），
  並全域節流以尊重 NVD 速率限制。用戶端仍保留本機快取（NvdCache）。
- 設定：在 `service.env` 填 `VSCAN_NVD_API_KEY=<你的 key>` 後 `systemctl restart vscan-license`。
- 代價：線上漏洞查詢需要授權服務在線；離線時僅已快取的結果可用。

## 防護中心（Cyber Protection 功能，v0.2+）

主視窗「防護中心」整合主動防護與鑑識：
- **Defender 控管**：一鍵開啟即時防護、更新病毒碼、執行快速掃描。
- **勒索防護**：開啟 Windows「受控資料夾存取」（Controlled Folder Access）。
- **外送連線監控**：列出已建立的對外 TCP 連線與擁有程序，標記未簽章／可疑者，可對遠端 IP 加防火牆封鎖。
- **自動啟動管理**：列舉 Run 機碼／啟動資料夾／自動啟動服務等常駐點，標記可疑，可停用（可復原）。
- **檔案完整性監控（FIM）**：對指定資料夾掛監看，檔案變更時跳系統匣通知。

背景監控（常駐系統匣）另會：偵測新出現的可疑連接埠（可自動限流至 0）、防毒異常、以及**新增的自動啟動／常駐項目**，發現即告警。

開始檢測（主畫面）新增三項唯讀稽核：**自動啟動稽核、安全事件稽核（近 7 天失敗登入／服務安裝／日誌清除等）、USB 儲存裝置歷史**。

全部為偵測／防護／強化導向，不含攻擊功能；變更系統的動作（停用常駐、封鎖 IP、Defender 設定）皆由使用者確認並寫入本機稽核。
