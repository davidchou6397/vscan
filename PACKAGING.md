# 發佈與簽章

目標：產出乾淨、已簽章的執行檔，減少 SmartScreen 與防毒誤判。全部在 **Windows** 上做
（需 .NET 8 SDK；簽章另需 Windows SDK 的 `signtool`）。

## 1. 發佈

```powershell
.\publish.ps1                 # framework-dependent、多檔（對防毒最友善；需目標機有 .NET 8）
.\publish.ps1 -SingleFile     # 單一 exe（方便，誤判機率略高）
.\publish.ps1 -SelfContained  # 內含 .NET（目標機免裝；檔案大）
```

降低誤判原則：**不加殼、不混淆**，優先 framework-dependent、非單檔。

## 2. 憑證：選哪一種

| 用途 | 憑證 | 效果 |
|---|---|---|
| 只在自己/內部幾台機器用 | **自簽**（下方指令） | 免費，但要把憑證匯入各機「受信任的根」才會信任；**解決不了別人機器的 SmartScreen** |
| 對外散布給客戶 | 向 CA 買 **OV** 程式碼簽章憑證 | 去掉「發行者不明」；SmartScreen 信譽需累積下載才消警告 |
| 想一次到位 | 向 CA 買 **EV** 程式碼簽章憑證 | SmartScreen **立即信任**，免累積信譽（通常需硬體權杖） |

### 產生自簽憑證（僅內部測試用）

```powershell
# 建立自簽程式碼簽章憑證（存入目前使用者的憑證存放區）
$cert = New-SelfSignedCertificate -Type CodeSigningCert `
  -Subject "CN=VScanHostCheck Dev" -CertStoreLocation Cert:\CurrentUser\My `
  -KeyExportPolicy Exportable -KeyUsage DigitalSignature `
  -NotAfter (Get-Date).AddYears(3)
$cert.Thumbprint          # 記下指紋，簽章時用

# 讓本機信任它（把憑證加進「受信任的根憑證授權單位」）——每台要跑的機器都要做
Export-Certificate -Cert $cert -FilePath .\vscan-dev.cer
Import-Certificate -FilePath .\vscan-dev.cer -CertStoreLocation Cert:\LocalMachine\Root
```

## 3. 簽章

```powershell
# 用憑證存放區指紋（建議；密碼不進命令列）
.\sign.ps1 -File .\publish\VScanHostCheck.exe -Thumbprint <上面的指紋>

# 或用 PFX 檔（CA 核發的多為 PFX）
.\sign.ps1 -File .\publish\VScanHostCheck.exe -PfxPath .\mycert.pfx
```

腳本會用 SHA-256 簽章並**加上時間戳**（憑證過期後既有簽章仍有效），最後自動 `verify`。

## 4. 被誤判時

- Microsoft Defender：到「Microsoft Security Intelligence」的誤判回報頁提交該 exe。
- 第三方防毒：各家有誤判申訴窗口；企業環境則把檔案雜湊/路徑加進允許清單。
- 申訴時可附上簽章資訊與供應商聯絡方式（publicsw7@gmail.com）佐證並非惡意。

> 注意：一鍵修復會改防火牆/帳戶/登錄檔，屬「會變更系統」的行為，即使簽章完善，
> 某些企業 EDR／ASR 規則仍可能攔截或告警——那是這類管理工具的正常待遇，需由管理員放行。
