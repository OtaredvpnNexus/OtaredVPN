using System.IO;
using System.Media;
using OtaredVpn.Core.Models;

namespace OtaredVpn.App.Services;

/// <summary>
/// Plays short, warm, tactile WAV cues on real VPN state transitions, switch toggles,
/// and Connection Doctor completion (zero hover sounds; respects Mute toggle).
/// </summary>
public sealed class SoundEngine
{
    private readonly string _soundsDir;
    public bool Enabled { get; set; } = true;

    public SoundEngine()
    {
        _soundsDir = Path.Combine(AppContext.BaseDirectory, "Assets", "Sounds");
    }

    public void PlayForState(ConnectionState state)
    {
        var file = state switch
        {
            ConnectionState.Connecting or ConnectionState.Verifying => "connecting.wav",
            ConnectionState.Connected => "connected.wav",
            ConnectionState.Disconnected => "disconnected.wav",
            ConnectionState.Reconnecting => "reconnecting.wav",
            ConnectionState.Error => "error.wav",
            _ => null
        };
        if (file != null) PlayFile(file);
    }

    public void PlayToggle() => PlayFile("toggle.wav");
    public void PlayDoctorReady() => PlayFile("doctor_ok.wav");

    private void PlayFile(string fileName)
    {
        if (!Enabled) return;
        var path = Path.Combine(_soundsDir, fileName);
        if (!File.Exists(path)) return;
        Task.Run(() =>
        {
            try
            {
                using var player = new SoundPlayer(path);
                player.Play();
            }
            catch { /* audio device unavailable */ }
        });
    }
}
