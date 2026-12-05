using System.Text.RegularExpressions;

namespace SecureVault.Security;

public enum Strength { TresFaible, Faible, Moyen, Fort, TresFort }

/// <summary>Estimation simple de la robustesse d'un mot de passe (entropie + pénalités).</summary>
public static class StrengthMeter
{
    private static readonly HashSet<string> Common = new(StringComparer.OrdinalIgnoreCase)
    {
        "123456","123456789","12345678","password","motdepasse","azerty","azertyuiop","qwerty","000000",
        "111111","123123","abc123","password1","iloveyou","admin","welcome","soleil","doudou","chouchou",
        "marseille","loulou","nicolas","julien","bonjour","1234","12345","letmein","football","monkey","dragon"
    };

    public static (Strength level, double entropyBits) Evaluate(string password)
    {
        if (string.IsNullOrEmpty(password)) return (Strength.TresFaible, 0);
        if (Common.Contains(password)) return (Strength.TresFaible, 0);

        int pool = 0;
        if (password.Any(char.IsLower)) pool += 26;
        if (password.Any(char.IsUpper)) pool += 26;
        if (password.Any(char.IsDigit)) pool += 10;
        if (password.Any(c => !char.IsLetterOrDigit(c))) pool += 33;

        double entropy = password.Length * Math.Log2(Math.Max(pool, 1));

        // Pénalités pour motifs prévisibles
        if (Regex.IsMatch(password, @"(.)\1{2,}")) entropy *= 0.8;                       // aaa
        if (Regex.IsMatch(password, @"(012|123|234|345|456|567|678|789|abc|bcd|cde|azer|qwer)", RegexOptions.IgnoreCase))
            entropy *= 0.8;
        if (Regex.IsMatch(password, @"(19|20)\d{2}")) entropy *= 0.9;                     // années

        var level = entropy switch
        {
            < 28 => Strength.TresFaible,
            < 36 => Strength.Faible,
            < 60 => Strength.Moyen,
            < 80 => Strength.Fort,
            _ => Strength.TresFort
        };
        return (level, entropy);
    }

    public static string Label(Strength s) => s switch
    {
        Strength.TresFaible => "Très faible",
        Strength.Faible => "Faible",
        Strength.Moyen => "Moyen",
        Strength.Fort => "Fort",
        _ => "Très fort"
    };

    public static ConsoleColor Color(Strength s) => s switch
    {
        Strength.TresFaible or Strength.Faible => ConsoleColor.Red,
        Strength.Moyen => ConsoleColor.Yellow,
        _ => ConsoleColor.Green
    };
}
