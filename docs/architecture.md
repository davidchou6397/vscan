# VScan 架構

VScan 是一套系統風險評估工具，對外網與內網做自動化弱點掃描、CVE/N-day 比對、
授權範圍內的非破壞性驗證，並產出中文報告。核心原則：**偵測 + 授權驗證 + 人工把關，
不武器化**（見 [boundary.md](boundary.md)）。

## 管線

```
標的（外網直連 / 內網經 Agent 外送）
      │
      ▼
 Orchestrator（併發調度，單一模組出錯不中斷）
      │   scanners: TLS · HTTP 標頭 · 服務探測 · 惡意程式
      ▼
 CVE / N-day 比對（CPE 指紋 × NVD feed+快取）
      │
      ▼
 規劃器（依發現提出後續檢查建議）
      │
      ▼
 驗證層（scope + 審核閘門）：Nuclei / Metasploit check-only
      │
      ▼
 去重 → 評分（外網 / 內網 / 整體）
      │
      ▼
 報告（JSON / HTML / Word / PDF / 儀表板）＋ 人工複核簽核
```

`pipeline.py` 把上面整條串成一個指令（`vscan.cli --auto`）：掃描 → 比對 → 規劃 →
（scope 內經審核閘門）主動驗證 → 去重 → 報告。

## 部署

- 後端部署在 GCP VM（apphub.center 子路徑），HTTPS 由 LB 終結。
- 內網 agent 跑在客戶內網，**僅對外發連線**（enroll / poll / post），客戶不開 inbound。
- 多租戶：agent 的 tenant 由 enroll token 決定；operator key 對應 tenant；跨租戶隔離。

## 更新

`update/` 監控上游（ARTEX 等）與 VScan 自己的 repo，用可插拔 LLM 整理成提案，
**人工核准後**才跑測試並 rebuild。沒有無人審核的自動改碼迴圈。
