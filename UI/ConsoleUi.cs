using System.Text;

namespace SecureVault.UI;

/// <summary>Helpers d'entrée/sortie console (saisie masquée, couleurs, confirmations).</summary>
public static class ConsoleUi
{
    public static void Write(string text, ConsoleColor color)
    {
        var prev = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.Write(text);
        Console.ForegroundColor = prev;
    }

    public static void WriteLine(string text, ConsoleColor color) => Write(text + Environment.NewLine, color);
    public static void Info(string text) => WriteLine(text, ConsoleColor.Cyan);
    public static void Success(string text) => WriteLine("✔ " + text, ConsoleColor.Green);
    public static void Warn(string text) => WriteLine("⚠ " + text, ConsoleColor.Yellow);
    public static void Error(string text) => WriteLine("✖ " + text, ConsoleColor.Red);

    public static string Prompt(string label, string? defaultValue = null)
    {
        Console.Write(defaultValue is null || defaultValue.Length == 0 ? $"{label} : " : $"{label} [{defaultValue}] : ");
        var input = Console.ReadLine();
        if (input is null) throw new EndOfStreamException();
        return input.Length == 0 && defaultValue is not null ? defaultValue : input.Trim();
    }

    /// <summary>Saisie masquée (affiche des « * »). Repli sur ReadLine si l'entrée est redirigée.</summary>
    public static string ReadSecret(string label)
    {
        Console.Write($"{label} : ");
        if (Console.IsInputRedirected)
        {
            var line = Console.ReadLine() ?? throw new EndOfStreamException();
            Console.WriteLine();
            return line;
        }

        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); break; }
            if (key.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0) { sb.Length--; Console.Write("\b \b"); }
                continue;
            }
            if (key.Key == ConsoleKey.Escape)
            {
                Console.Write(new string('\b', sb.Length) + new string(' ', sb.Length) + new string('\b', sb.Length));
                sb.Clear();
                continue;
            }
            if (!char.IsControl(key.KeyChar)) { sb.Append(key.KeyChar); Console.Write('*'); }
        }
        return sb.ToString();
    }

    public static bool Confirm(string question, bool defaultYes = false)
    {
        var answer = Prompt($"{question} ({(defaultYes ? "O/n" : "o/N")})").ToLowerInvariant();
        if (answer.Length == 0) return defaultYes;
        return answer is "o" or "oui" or "y" or "yes";
    }

    public static int PromptInt(string label, int defaultValue, int min, int max)
    {
        while (true)
        {
            var s = Prompt(label, defaultValue.ToString());
            if (int.TryParse(s, out var v) && v >= min && v <= max) return v;
            Error($"Entrez un nombre entre {min} et {max}.");
        }
    }

    public static string Mask(string secret) => string.IsNullOrEmpty(secret) ? "" : new string('•', Math.Min(secret.Length, 12));
}
