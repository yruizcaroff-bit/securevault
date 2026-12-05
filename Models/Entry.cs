namespace SecureVault.Models;

/// <summary>Une entrée du coffre (un compte / identifiant).</summary>
public sealed class Entry
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Title { get; set; } = "";
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string Url { get; set; } = "";
    public string Notes { get; set; } = "";
    public List<string> Tags { get; set; } = new();

    /// <summary>Secret TOTP (Base32) pour la double authentification, optionnel.</summary>
    public string TotpSecret { get; set; } = "";

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>Anciens mots de passe (les plus récents en premier).</summary>
    public List<PasswordHistoryItem> History { get; set; } = new();

    public void ChangePassword(string newPassword)
    {
        if (newPassword == Password) return;
        if (!string.IsNullOrEmpty(Password))
        {
            History.Insert(0, new PasswordHistoryItem { Password = Password, ChangedAt = DateTime.UtcNow });
            if (History.Count > 5) History.RemoveRange(5, History.Count - 5);
        }
        Password = newPassword;
        UpdatedAt = DateTime.UtcNow;
    }
}

public sealed class PasswordHistoryItem
{
    public string Password { get; set; } = "";
    public DateTime ChangedAt { get; set; }
}
