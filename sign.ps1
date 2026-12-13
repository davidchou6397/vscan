<#
  以 Authenticode 簽章（在 Windows PowerShell 執行，需 Windows SDK 的 signtool）

  擇一提供憑證來源：
    # (建議) 用憑證存放區中的指紋，密碼不會進命令列歷史
    .\sign.ps1 -File .\publish\VScanHostCheck.exe -Thumbprint <指紋>

    # 或用 PFX 檔
    .\sign.ps1 -File .\publish\VScanHostCheck.exe -PfxPath .\mycert.pfx

  省略 -PfxPassword 時，若 PFX 有密碼，signtool 會自行提示輸入（比寫在命令列安全）。
#>
param(
  [Parameter(Mandatory)][string]$File,
  [string]$PfxPath,
  [string]$PfxPassword,
  [string]$Thumbprint,
  [string]$TimestampUrl = "http://timestamp.digicert.com"
)
$ErrorActionPreference = "Stop"

# 找最新的 signtool.exe（Windows SDK）
$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" `
  -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) { throw "找不到 signtool.exe，請安裝 Windows SDK（含 Signing Tools）。" }

$signArgs = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
if ($Thumbprint)   { $signArgs += @("/sha1", $Thumbprint) }
elseif ($PfxPath)  {
  $signArgs += @("/f", $PfxPath)
  if ($PfxPassword) { $signArgs += @("/p", $PfxPassword) }
}
else { throw "請提供 -Thumbprint（憑證存放區）或 -PfxPath（PFX 檔）。" }
$signArgs += $File

Write-Host "簽章：$File"
& $signtool.FullName @signArgs

Write-Host "`n驗證簽章："
& $signtool.FullName verify /pa /v $File
