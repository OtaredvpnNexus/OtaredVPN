using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace OtaredVpn.Core.Security;

/// <summary>
/// Windows DPAPI-backed encrypted storage (ProtectedData.Protect).
/// All stored configs, OpenVPN credentials, subscriptions, and license state
/// are encrypted at rest per Windows user account.
/// </summary>
public sealed class DpapiStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("OtaredVPN.Windows.DPAPI.v1");
    private readonly string _rootDir;
    private readonly object _lock = new();

    public DpapiStore(string? rootDirectory = null)
    {
        _rootDir = rootDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "OtaredVPN",
            "vault");
        Directory.CreateDirectory(_rootDir);
    }

    public string RootDirectory => _rootDir;

    public void PutString(string key, string plaintext)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        var bytes = Encoding.UTF8.GetBytes(plaintext);
        var protectedBytes = OperatingSystem.IsWindows()
            ? ProtectedData.Protect(bytes, Entropy, DataProtectionScope.CurrentUser)
            : ProtectCrossPlatform(bytes);
        var path = ResolvePath(key);
        var tmp = path + ".tmp";
        lock (_lock)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(tmp, protectedBytes);
            File.Move(tmp, path, overwrite: true);
        }
    }

    public string? GetString(string key)
    {
        var path = ResolvePath(key);
        lock (_lock)
        {
            if (!File.Exists(path)) return null;
            try
            {
                var protectedBytes = File.ReadAllBytes(path);
                var plain = OperatingSystem.IsWindows()
                    ? ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser)
                    : UnprotectCrossPlatform(protectedBytes);
                return Encoding.UTF8.GetString(plain);
            }
            catch
            {
                return null;
            }
        }
    }

    public void PutJson<T>(string key, T value)
    {
        var json = JsonSerializer.Serialize(value, JsonOpts);
        PutString(key, json);
    }

    public T? GetJson<T>(string key)
    {
        var raw = GetString(key);
        if (string.IsNullOrWhiteSpace(raw)) return default;
        try
        {
            return JsonSerializer.Deserialize<T>(raw, JsonOpts);
        }
        catch
        {
            return default;
        }
    }

    public void Remove(string key)
    {
        var path = ResolvePath(key);
        lock (_lock)
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    private static byte[] ProtectCrossPlatform(byte[] plain)
    {
        var key = SHA256.HashData(Encoding.UTF8.GetBytes(Environment.UserName + ":" + Environment.MachineName + ":OtaredVPN.Unix.v1"));
        var nonce = RandomNumberGenerator.GetBytes(12);
        var cipher = new byte[plain.Length];
        var tag = new byte[16];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plain, cipher, tag);
        var outBuf = new byte[12 + 16 + cipher.Length];
        Buffer.BlockCopy(nonce, 0, outBuf, 0, 12);
        Buffer.BlockCopy(tag, 0, outBuf, 12, 16);
        Buffer.BlockCopy(cipher, 0, outBuf, 28, cipher.Length);
        return outBuf;
    }

    private static byte[] UnprotectCrossPlatform(byte[] blob)
    {
        var key = SHA256.HashData(Encoding.UTF8.GetBytes(Environment.UserName + ":" + Environment.MachineName + ":OtaredVPN.Unix.v1"));
        var nonce = blob[..12];
        var tag = blob[12..28];
        var cipher = blob[28..];
        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(nonce, cipher, tag, plain);
        return plain;
    }

    private string ResolvePath(string key)
    {
        var safe = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))).ToLowerInvariant();
        return Path.Combine(_rootDir, safe + ".dpapi");
    }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };
}
