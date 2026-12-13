<#
  VScanHostCheck 發佈腳本（在 Windows PowerShell 執行）

  用法：
    .\publish.ps1                     # 預設：framework-dependent、多檔（對防毒最友善）
    .\publish.ps1 -SingleFile         # 單一 exe（較方便，但誤判機率略高）
    .\publish.ps1 -SelfContained      # 內含 .NET，不需目標機安裝執行階段

  為降低防毒誤判，預設不自包含、不單檔、不加殼。
#>
param(
  [string]$Configuration = "Release",
  [string]$Runtime = "win-x64",
  [switch]$SelfContained,
  [switch]$SingleFile,
  [string]$Output = "publish"
)
$ErrorActionPreference = "Stop"

$sc = if ($SelfContained) { "true" } else { "false" }
$props = @("-p:PublishSingleFile=$([bool]$SingleFile)".ToLower())
if ($SingleFile -and $SelfContained) {
  $props += "-p:IncludeNativeLibrariesForSelfExtract=true"
}

Write-Host "dotnet publish  config=$Configuration  runtime=$Runtime  self-contained=$sc  single-file=$([bool]$SingleFile)"
dotnet publish .\VScanHostCheck.csproj -c $Configuration -r $Runtime `
  --self-contained $sc $props -o $Output

$exe = Join-Path $Output "VScanHostCheck.exe"
Write-Host ""
Write-Host "完成：$exe"
Write-Host "下一步：用 .\sign.ps1 -File `"$exe`" 簽章（見 PACKAGING.md）。"
