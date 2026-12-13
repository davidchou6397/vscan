using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;

namespace VScanHostCheck;

/// <summary>把十六進位顏色字串（如 #c0392b）轉成畫刷，供 DataGrid 的風險標籤上色。</summary>
public sealed class StringToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        try
        {
            if (value is string hex && !string.IsNullOrEmpty(hex))
                return new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        }
        catch { /* 退回灰色 */ }
        return new SolidColorBrush(Color.FromRgb(0x7f, 0x8c, 0x8d));
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
