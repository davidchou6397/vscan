using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>所有檢查模組的介面。每個 Run() 回傳零到多個結果；不得拋出例外，
/// 無法檢查時回傳一筆 Info 結果說明原因。</summary>
public interface ICheck
{
    string Name { get; }
    IEnumerable<CheckResult> Run();
}
