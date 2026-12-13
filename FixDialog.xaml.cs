using System.Collections.Generic;
using System.Linq;
using System.Windows;
using VScanHostCheck.Remediation;

namespace VScanHostCheck;

public partial class FixDialog : Window
{
    /// <summary>清單中的一列。CheckBox 雙向綁定 IsSelected。</summary>
    public sealed class FixOption
    {
        public required IRemediation Fixer { get; init; }
        public bool IsSelected { get; set; }
        public string Title => Fixer.Title;
        public string Action => Fixer.Action;
        public string RiskLabel => Fixer.Risk == FixRisk.Caution
            ? "⚠ 可能影響連線／需重開機，請自行確認"
            : "可安心套用";
        public string RiskColor => Fixer.Risk == FixRisk.Caution ? "#c0392b" : "#1e8449";
    }

    private readonly List<FixOption> _options;

    public FixDialog(IEnumerable<IRemediation> fixers)
    {
        InitializeComponent();
        // Safe 預設勾選；Caution 預設不勾。
        _options = fixers.Select(f => new FixOption
        {
            Fixer = f, IsSelected = f.Risk == FixRisk.Safe,
        }).ToList();
        OptionList.ItemsSource = _options;
    }

    /// <summary>使用者選定要套用的修復。</summary>
    public IReadOnlyList<IRemediation> Selected =>
        _options.Where(o => o.IsSelected).Select(o => o.Fixer).ToList();

    public bool CreateRestorePoint => RestorePointCheck.IsChecked == true;

    private void Apply_Click(object sender, RoutedEventArgs e)
    {
        if (Selected.Count == 0)
        {
            MessageBox.Show(this, "尚未勾選任何項目。", "一鍵修復",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        DialogResult = true;
    }
}
