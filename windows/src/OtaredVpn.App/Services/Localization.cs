using System.Globalization;

namespace OtaredVpn.App.Services;

public static class L
{
    public static bool IsPersian { get; private set; }

    public static void SetLanguage(string langSetting)
    {
        IsPersian = (langSetting ?? "system").ToLowerInvariant() switch
        {
            "fa" => true,
            "en" => false,
            _ => CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("fa", StringComparison.OrdinalIgnoreCase)
        };
    }

    public static string T(string en, string fa) => IsPersian ? fa : en;
}
