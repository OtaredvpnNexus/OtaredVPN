using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using OtaredVpn.Core.Security;

namespace OtaredVpn.Service;

/// <summary>
/// Manages official Windows child processes for sing-box, Xray-core, WireGuard (via sing-box endpoint),
/// and OpenVPN with bounded 512-line redacted log ring, ANSI stripping, and fast (<1s) clean teardown.
/// </summary>
public sealed partial class EngineProcessHost : IDisposable
{
    private const int MaxLogLines = 512;
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private readonly ConcurrentQueue<string> _logs = new();
    private Process? _process;
    private readonly List<string> _tempFiles = new();
    private readonly object _procLock = new();

    public event Action<string>? LogReceived;
    public event Action<int>? ExitedUnexpectedly;

    public bool IsRunning
    {
        get
        {
            lock (_procLock) return _process is { HasExited: false };
        }
    }

    public IReadOnlyList<string> SnapshotLogs() => _logs.ToArray();

    public void ClearLogs()
    {
        while (_logs.TryDequeue(out _)) { }
    }

    public string WriteTempConfig(string fileName, string content)
    {
        var dir = Path.Combine(Path.GetTempPath(), "OtaredVPN", "runtime");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, fileName);
        File.WriteAllText(path, content, Utf8NoBom);
        lock (_procLock)
        {
            if (!_tempFiles.Contains(path))
                _tempFiles.Add(path);
        }
        return path;
    }

    public Task StartAsync(string exePath, string arguments, string workingDir, CancellationToken ct)
    {
        if (!File.Exists(exePath))
            throw new FileNotFoundException($"Engine binary not found: {exePath}");

        lock (_procLock)
        {
            // Stop any previously running process WITHOUT deleting freshly written config files!
            StopProcessOnlyLocked();

            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = arguments,
                WorkingDirectory = workingDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += (_, e) => { if (e.Data != null) RecordLog(e.Data); };
            proc.ErrorDataReceived += (_, e) => { if (e.Data != null) RecordLog(e.Data); };
            proc.Exited += (_, _) =>
            {
                int code = -1;
                try { code = proc.ExitCode; } catch { }
                ExitedUnexpectedly?.Invoke(code);
            };

            if (!proc.Start())
                throw new InvalidOperationException($"Failed to start engine process: {Path.GetFileName(exePath)}");

            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            _process = proc;
        }

        return Task.CompletedTask;
    }

    public async Task StopAsync()
    {
        Process? proc;
        lock (_procLock)
        {
            proc = _process;
            _process = null;
        }

        if (proc != null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    using var cts = new CancellationTokenSource(800);
                    await proc.WaitForExitAsync(cts.Token);
                }
            }
            catch { /* guaranteed <1s teardown */ }
            finally
            {
                proc.Dispose();
            }
        }

        CleanupTempFiles();
    }

    private void StopProcessOnlyLocked()
    {
        if (_process != null)
        {
            try { if (!_process.HasExited) _process.Kill(entireProcessTree: true); } catch { }
            _process.Dispose();
            _process = null;
        }
    }

    private void CleanupTempFiles()
    {
        List<string> toDelete;
        lock (_procLock)
        {
            toDelete = new List<string>(_tempFiles);
            _tempFiles.Clear();
        }
        foreach (var f in toDelete)
        {
            try { if (File.Exists(f)) File.Delete(f); } catch { }
        }
    }

    private void RecordLog(string rawLine)
    {
        var noAnsi = AnsiRegex().Replace(rawLine, "");
        var safe = SupportRedactor.Mask(noAnsi);
        var entry = $"[{DateTime.Now:HH:mm:ss}] {safe}";
        _logs.Enqueue(entry);
        while (_logs.Count > MaxLogLines) _logs.TryDequeue(out _);
        LogReceived?.Invoke(entry);
    }

    [GeneratedRegex(@"\x1B\[[0-9;]*[mK]")]
    private static partial Regex AnsiRegex();

    public void Dispose()
    {
        lock (_procLock) StopProcessOnlyLocked();
        CleanupTempFiles();
    }
}
