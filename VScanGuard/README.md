# VScanGuard（NativeAOT 自我防護元件）

無 JIT 的原生小程式。因為沒有 JIT，它能開 **ACG（禁動態可執行記憶體）**——這是
.NET(JIT) 主程式開不了的——大幅提高反 shellcode 注入門檻，再加上 Extension Point
Disable 與 Image Load 政策，然後做一次自我注入自檢（模組 + 執行緒）。

**只偵測與自我強化，不含任何注入手法。**

## 建置（在 Windows，需 NativeAOT 工具鏈）

```powershell
dotnet publish .\VScanGuard\VScanGuard.csproj -c Release -r win-x64
# 產物：bin\Release\net8.0\win-x64\publish\VScanGuard.exe
```

NativeAOT 需安裝 Visual Studio 的「使用 C++ 的桌面開發」工作負載（提供原生連結器）。

## 執行

```
VScanGuard.exe
```

- 先套用緩解（ACG / ExtensionPointDisable / ImageLoad），印出成功套用的項目。
- 再自檢，印出發現；結束碼：`0`=乾淨、`2`=疑似。
- 可獨立跑，或由主程式（VScanHostCheck）在做敏感操作前先呼叫它、依結束碼決定是否繼續。

## 為什麼要獨立一支

主程式是 WPF + JIT，開不了 ACG/CIG（會擋掉 JIT 與未簽模組）。把「需要無 JIT 才能
硬擋」的自我防護切出來成這支 NativeAOT 元件，主程式維持原樣。

## 說明與限制

- CIG（只准簽章 DLL，`ProcessSignaturePolicy`）預設不開：相容性風險高；要開需先確保
  相依 DLL 都符合簽章政策（見程式內註解）。
- 緩解是「提高門檻」，不是牆：admin/SYSTEM 或核心層對手仍可能繞過。
- 執行緒自檢在少數情況可能誤報，標為「疑似、需人工確認」。
