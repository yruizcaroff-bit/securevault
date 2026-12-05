namespace SecureVault.Models;

/// <summary>Contenu déchiffré du coffre.</summary>
public sealed class Vault
{
    public List<Entry> Entries { get; set; } = new();

    /// <summary>Délai d'inactivité avant verrouillage automatique (minutes).</summary>
    public int AutoLockMinutes { get; set; } = 5;

    /// <summary>Délai avant effacement du presse-papiers (secondes).</summary>
    public int ClipboardClearSeconds { get; set; } = 20;

    public IEnumerable<Entry> Search(string query)
    {
        var q = query.Trim();
        return Entries.Where(e =>
            e.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            e.Username.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            e.Url.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            e.Tags.Any(t => t.Contains(q, StringComparison.OrdinalIgnoreCase)));
    }
}
