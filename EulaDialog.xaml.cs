using System.Windows;

namespace VScanHostCheck;

public partial class EulaDialog : Window
{
    // 免責聲明為範本，正式發行前建議請律師依當地法規（如台灣個資法）審閱調整。
    private const string Terms =
        "本軟體（VScan Host Check，下稱「本工具」）為資安健檢與系統強化之用途。使用前請詳閱並同意下列條款：\n\n" +
        "1. 授權使用：您僅得對「您本人擁有或已取得明確書面授權」之電腦與網路使用本工具。對未經授權之系統進行掃描或變更，可能違反法律，後果由您自行承擔。\n\n" +
        "2. 系統變更：本工具的「一鍵修復」會變更本機設定（防火牆、帳戶、UAC、SMB、RDP 等）。您應在了解影響後、於確認清單中自行選擇套用；套用前本工具會嘗試建立系統還原點。\n\n" +
        "3. 無擔保：本工具以「現狀」提供，不對適用性、正確性或不中斷運作作任何明示或默示擔保。線上漏洞比對（NVD 關鍵字）可能有誤判，僅供參考，需人工確認。\n\n" +
        "4. 責任限制：在法律允許之最大範圍內，作者與貢獻者不對因使用或無法使用本工具所生之任何直接或間接損害負責。\n\n" +
        "5. 本機紀錄：本工具會在本機（%APPDATA%\\VScanHostCheck\\audit.log）記錄自身執行的動作，供您自行查核。本工具不會自動將您的檔案內容、瀏覽或操作行為傳送給任何人，也不會向任何執法或主管機關通報。\n\n" +
        "6. 匿名使用統計：為統計使用人數與區域分布、並支援授權管理，本工具於每次執行時會上傳一筆『去識別化』資料：匿名安裝識別碼、雜湊後的硬體指紋、程式版本、作業系統、CPU 型號、記憶體與裝置數量、以及系統地區／時區（國家層級，非精確定位）。不會上傳原始 MAC 或序號、您的使用者名稱、檔案或行為。您可在系統匣選單隨時『檢視上傳內容』或關閉此功能。\n\n" +
        "7. 硬體綁定授權：本工具可採硬體綁定授權（以機器識別碼、網卡、CPU 等計算之硬體指紋 HWID）。啟用鎖機時，僅限已授權之硬體可執行。\n\n" +
        "8. 自動更新：本工具可自動檢查並下載更新，經 SHA256 完整性校驗與簽章檢查後、徵得您同意再安裝並重啟。\n\n" +
        "9. 合規：您應遵守所在地之法律與規範（如台灣個人資料保護法）。若於組織內部署，應依該組織之政策與揭露要求使用。\n\n" +
        "若您不同意上述任一條款，請勿使用本工具。";

    public EulaDialog()
    {
        InitializeComponent();
        EulaText.Text = Terms;
    }

    private void Agree_Click(object sender, RoutedEventArgs e)
    {
        if (AgreeCheck.IsChecked != true)
        {
            MessageBox.Show(this, "請先勾選同意，或選擇「不同意（結束）」。", "使用條款",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        DialogResult = true;
    }

    private void Decline_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
