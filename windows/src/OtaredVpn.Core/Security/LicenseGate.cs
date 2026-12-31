using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace OtaredVpn.Core.Security;

/// <summary>
/// Offline exact-match license activation gate matching Android LicenseGate.kt:
/// SHA-256("otared-license-v3:" + candidate) compared in constant time.
/// Plaintext key is never embedded in source or binaries.
/// </summary>
public sealed class LicenseGate
{
    public const string HashDomain = "otared-license-v3:";
    private const string VaultKey = "license.key";
    private static readonly Regex Sha256Hex = new("^[0-9A-F]{64}$", RegexOptions.Compiled);

    private readonly DpapiStore _store;
    private readonly string _expectedDigestHex;

    public LicenseGate(DpapiStore store, string expectedDigestHex)
    {
        _store = store;
        _expectedDigestHex = expectedDigestHex.Trim().ToUpperInvariant();
    }

    public bool IsUnlocked()
    {
        var stored = _store.GetString(VaultKey);
        return !string.IsNullOrWhiteSpace(stored) && Matches(stored);
    }

    public (bool Success, string? ErrorCode) Activate(string key)
    {
        var candidate = (key ?? "").Trim();
        if (candidate.Length == 0) return (false, Fingerprint(""));
        if (!Matches(candidate)) return (false, Fingerprint(candidate));
        _store.PutString(VaultKey, candidate);
        return (true, null);
    }

    public bool Matches(string key)
    {
        if (!Sha256Hex.IsMatch(_expectedDigestHex)) return false;
        var candidate = (key ?? "").Trim();
        if (candidate.Length == 0) return false;
        var actualHex = Sha256Upper(HashDomain + candidate);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(actualHex),
            Encoding.UTF8.GetBytes(_expectedDigestHex));
    }

    private static string Fingerprint(string entry) =>
        Sha256Upper(string.IsNullOrWhiteSpace(entry) ? "empty" : entry)[..8];

    public static string Sha256Upper(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
}
