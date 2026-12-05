using System.Diagnostics;

namespace SecureVault.UI;

/// <summary>
/// Presse-papiers multiplateforme via les outils système :
/// Windows : clip / PowerShell, macOS : pbcopy, Linux : wl-copy, xclip ou xsel.
/// </summary>
public static class Clipboard
{
    private static CancellationTokenSource? _clearCts;

    public static bool TrySet(string text)
    {
        try
        {
            if (OperatingSystem.IsWindows())
                return Run("powershell", "-NoProfile -Command \"$input | Set-Clipboard\"", text)
                       || Run("clip", "", text);
            if (OperatingSystem.IsMacOS())
                return Run("pbcopy", "", text);

            return Run("wl-copy", "", text)
                || Run("xclip", "-selection clipboard", text)
                || Run("xsel", "--clipboard --input", text);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Copie puis efface automatiquement le presse-papiers après <paramref name="seconds"/> secondes.</summary>
    public static bool SetWithAutoClear(string text, int seconds)
    {
        if (!TrySet(text)) return false;
        _clearCts?.Cancel();
        var cts = new CancellationTokenSource();
        _clearCts = cts;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(seconds), cts.Token);
                TrySet(" ");
            }
            catch (TaskCanceledException) { }
        });
        return true;
    }

    public static void ClearNow()
    {
        _clearCts?.Cancel();
        TrySet(" ");
    }

    private static bool Run(string file, string args, string input)
    {
        try
        {
            var psi = new ProcessStartInfo(file, args)
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p is null) return false;
            p.StandardInput.Write(input);
            p.StandardInput.Close();
            if (!p.WaitForExit(3000)) { try { p.Kill(); } catch { } return false; }
            return p.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false; // outil absent
        }
    }
}
