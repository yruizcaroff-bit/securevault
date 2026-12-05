using SecureVault.Crypto;
using SecureVault.Models;
using SecureVault.Security;
using SecureVault.Storage;
using SecureVault.UI;

namespace SecureVault;

/// <summary>Boucle principale de l'application (shell interactif).</summary>
public sealed class App
{
    private const int MaxUnlockAttempts = 5;
    private const int MinMasterLength = 12;

    private readonly VaultStore _store;
    private Vault? _vault;
    private DateTime _lastActivity = DateTime.UtcNow;
    private List<Entry> _lastListing = new();

    public App(string vaultPath) => _store = new VaultStore(vaultPath);

    public int Run()
    {
        PrintBanner();
        try
        {
            if (!_store.Exists)
            {
                if (!CreateVault()) return 1;
            }
            else if (!UnlockInteractive())
            {
                return 1;
            }

            CommandLoop();
            return 0;
        }
        catch (EndOfStreamException)
        {
            Console.WriteLine();
            return 0;
        }
        finally
        {
            Clipboard.ClearNow();
            _store.Lock();
            _vault = null;
        }
    }

    // ───────────────────────── Démarrage ─────────────────────────

    private static void PrintBanner()
    {
        ConsoleUi.WriteLine("""
          ╔══════════════════════════════════════╗
          ║   SecureVault — gestionnaire de mdp  ║
          ║   AES-256-GCM · PBKDF2-SHA256        ║
          ╚══════════════════════════════════════╝
        """, ConsoleColor.Cyan);
    }

    private bool CreateVault()
    {
        ConsoleUi.Info($"Aucun coffre trouvé. Création d'un nouveau coffre : {_store.Path}");
        ConsoleUi.Warn("Le mot de passe maître ne peut PAS être récupéré. Ne l'oubliez pas.");

        var master = AskNewMasterPassword();
        if (master is null) return false;

        ConsoleUi.Info("Dérivation de la clé…");
        _vault = _store.Create(master);
        ConsoleUi.Success("Coffre créé et déverrouillé.");
        Touch();
        return true;
    }

    private string? AskNewMasterPassword()
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var p1 = ConsoleUi.ReadSecret("Nouveau mot de passe maître");
            if (p1.Length < MinMasterLength)
            {
                ConsoleUi.Error($"Minimum {MinMasterLength} caractères.");
                continue;
            }
            var (level, bits) = StrengthMeter.Evaluate(p1);
            if (level < Strength.Moyen)
            {
                ConsoleUi.Error($"Mot de passe trop faible ({StrengthMeter.Label(level)}, ~{bits:0} bits). Astuce : utilisez une phrase de passe.");
                continue;
            }
            var p2 = ConsoleUi.ReadSecret("Confirmez");
            if (p1 != p2)
            {
                ConsoleUi.Error("Les mots de passe ne correspondent pas.");
                continue;
            }
            return p1;
        }
        ConsoleUi.Error("Trop d'essais.");
        return null;
    }

    private bool UnlockInteractive()
    {
        for (int attempt = 1; attempt <= MaxUnlockAttempts; attempt++)
        {
            var pwd = ConsoleUi.ReadSecret("Mot de passe maître");
            ConsoleUi.Info("Déverrouillage…");
            Vault? vault;
            try
            {
                vault = _store.Unlock(pwd);
            }
            catch (Exception ex) when (ex is InvalidDataException or FormatException or System.Text.Json.JsonException)
            {
                ConsoleUi.Error($"Fichier coffre corrompu : {ex.Message}");
                ConsoleUi.Info($"Une sauvegarde existe peut-être : {_store.Path}.bak");
                return false;
            }

            if (vault is not null)
            {
                _vault = vault;
                Touch();
                ConsoleUi.Success($"Coffre déverrouillé ({vault.Entries.Count} entrée(s)).");
                return true;
            }

            // Délai croissant pour ralentir les tentatives successives
            var delay = TimeSpan.FromSeconds(Math.Pow(2, attempt - 1));
            ConsoleUi.Error($"Mot de passe incorrect ({attempt}/{MaxUnlockAttempts}).");
            if (attempt < MaxUnlockAttempts) Thread.Sleep(delay);
        }
        ConsoleUi.Error("Nombre maximal de tentatives atteint.");
        return false;
    }

    // ───────────────────────── Boucle de commandes ─────────────────────────

    private void CommandLoop()
    {
        ConsoleUi.Info("Tapez « aide » pour la liste des commandes.");
        while (true)
        {
            ConsoleUi.Write("\nvault> ", ConsoleColor.Magenta);
            var line = Console.ReadLine();
            if (line is null) return;

            if (IsAutoLockExpired())
            {
                ConsoleUi.Warn("Coffre verrouillé automatiquement après inactivité.");
                LockVault();
                if (!UnlockInteractive()) return;
                continue; // on ignore la commande saisie avant le reverrouillage
            }
            Touch();

            var parts = line.Trim().Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) continue;
            var cmd = parts[0].ToLowerInvariant();
            var arg = parts.Length > 1 ? parts[1].Trim() : "";

            try
            {
                switch (cmd)
                {
                    case "aide" or "help" or "?": PrintHelp(); break;
                    case "liste" or "ls": ListEntries(arg); break;
                    case "ajouter" or "add": AddEntry(); break;
                    case "voir" or "show": ShowEntry(arg); break;
                    case "modifier" or "edit": EditEntry(arg); break;
                    case "supprimer" or "rm": DeleteEntry(arg); break;
                    case "chercher" or "find": Search(arg); break;
                    case "copier" or "cp": Copy(arg); break;
                    case "otp": ShowOtp(arg); break;
                    case "generer" or "gen": GenerateInteractive(); break;
                    case "audit": Audit(); break;
                    case "historique": ShowHistory(arg); break;
                    case "maitre": ChangeMaster(); break;
                    case "reglages": Settings(); break;
                    case "verrouiller" or "lock":
                        LockVault();
                        if (!UnlockInteractive()) return;
                        break;
                    case "quitter" or "exit" or "q": return;
                    case "clear" or "cls": Console.Clear(); break;
                    default: ConsoleUi.Error($"Commande inconnue : {cmd}. Tapez « aide »."); break;
                }
            }
            catch (EndOfStreamException) { throw; }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException)
            {
                ConsoleUi.Error(ex.Message);
            }
        }
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
          liste [tag]           Liste les entrées (filtre optionnel par tag)
          chercher <texte>      Recherche par titre, identifiant, URL ou tag
          ajouter               Ajoute une entrée
          voir <n>              Affiche une entrée (mot de passe masqué)
          modifier <n>          Modifie une entrée
          supprimer <n>         Supprime une entrée
          copier <n> [id]       Copie le mot de passe (ou l'identifiant avec « id »)
          otp <n>               Affiche le code 2FA (TOTP) d'une entrée
          historique <n>        Anciens mots de passe d'une entrée
          generer               Génère un mot de passe ou une phrase de passe
          audit                 Détecte les mots de passe faibles, réutilisés ou anciens
          maitre                Change le mot de passe maître
          reglages              Verrouillage auto, effacement du presse-papiers
          verrouiller           Verrouille le coffre
          quitter               Quitte (verrouille et efface le presse-papiers)

          <n> = numéro affiché par la dernière commande « liste » ou « chercher ».
        """);
    }

    // ───────────────────────── Commandes ─────────────────────────

    private void ListEntries(string tagFilter)
    {
        var entries = Vault.Entries.AsEnumerable();
        if (tagFilter.Length > 0)
            entries = entries.Where(e => e.Tags.Any(t => t.Equals(tagFilter, StringComparison.OrdinalIgnoreCase)));
        PrintListing(entries);
    }

    private void Search(string query)
    {
        if (query.Length == 0) throw new ArgumentException("Usage : chercher <texte>");
        PrintListing(Vault.Search(query));
    }

    private void PrintListing(IEnumerable<Entry> entries)
    {
        _lastListing = entries.OrderBy(e => e.Title, StringComparer.OrdinalIgnoreCase).ToList();
        if (_lastListing.Count == 0) { ConsoleUi.Info("Aucune entrée."); return; }

        Console.WriteLine($"  {"#",-4}{"Titre",-24}{"Identifiant",-28}{"Tags",-20}");
        Console.WriteLine("  " + new string('─', 76));
        for (int i = 0; i < _lastListing.Count; i++)
        {
            var e = _lastListing[i];
            var flags = string.IsNullOrEmpty(e.TotpSecret) ? "" : " [2FA]";
            Console.WriteLine($"  {i + 1,-4}{Trunc(e.Title + flags, 23),-24}{Trunc(e.Username, 27),-28}{Trunc(string.Join(", ", e.Tags), 20),-20}");
        }
    }

    private void AddEntry()
    {
        var e = new Entry();
        e.Title = ConsoleUi.Prompt("Titre (ex : GitHub)");
        if (e.Title.Length == 0) throw new ArgumentException("Le titre est obligatoire.");
        e.Username = ConsoleUi.Prompt("Identifiant / e-mail");
        e.Url = ConsoleUi.Prompt("URL", "");
        e.Password = AskPasswordOrGenerate();
        e.Tags = ParseTags(ConsoleUi.Prompt("Tags (séparés par des virgules)", ""));
        e.Notes = ConsoleUi.Prompt("Notes", "");
        e.TotpSecret = AskTotpSecret("");

        Vault.Entries.Add(e);
        Persist();
        ConsoleUi.Success($"« {e.Title} » ajouté.");
    }

    private void ShowEntry(string arg)
    {
        var e = Resolve(arg);
        var (level, bits) = StrengthMeter.Evaluate(e.Password);
        Console.WriteLine();
        ConsoleUi.WriteLine($"  {e.Title}", ConsoleColor.White);
        Console.WriteLine($"  Identifiant : {e.Username}");
        Console.Write($"  Mot de passe: {ConsoleUi.Mask(e.Password)}  ");
        ConsoleUi.WriteLine($"({StrengthMeter.Label(level)}, ~{bits:0} bits)", StrengthMeter.Color(level));
        if (e.Url.Length > 0) Console.WriteLine($"  URL         : {e.Url}");
        if (e.Tags.Count > 0) Console.WriteLine($"  Tags        : {string.Join(", ", e.Tags)}");
        if (e.TotpSecret.Length > 0) Console.WriteLine("  2FA         : activée (commande « otp »)");
        if (e.Notes.Length > 0) Console.WriteLine($"  Notes       : {e.Notes}");
        Console.WriteLine($"  Créée le    : {e.CreatedAt.ToLocalTime():dd/MM/yyyy HH:mm}");
        Console.WriteLine($"  Modifiée le : {e.UpdatedAt.ToLocalTime():dd/MM/yyyy HH:mm}");

        if (ConsoleUi.Confirm("Afficher le mot de passe en clair ?"))
        {
            ConsoleUi.WriteLine($"  {e.Password}", ConsoleColor.Yellow);
            ConsoleUi.Prompt("Appuyez sur Entrée pour masquer", "");
            if (!Console.IsOutputRedirected) TryEraseLines(2);
        }
    }

    private void EditEntry(string arg)
    {
        var e = Resolve(arg);
        ConsoleUi.Info("Laissez vide pour conserver la valeur actuelle.");
        e.Title = ConsoleUi.Prompt("Titre", e.Title);
        e.Username = ConsoleUi.Prompt("Identifiant", e.Username);
        e.Url = ConsoleUi.Prompt("URL", e.Url);
        if (ConsoleUi.Confirm("Changer le mot de passe ?"))
            e.ChangePassword(AskPasswordOrGenerate());
        e.Tags = ParseTags(ConsoleUi.Prompt("Tags", string.Join(", ", e.Tags)));
        e.Notes = ConsoleUi.Prompt("Notes", e.Notes);
        if (ConsoleUi.Confirm("Modifier le secret 2FA (TOTP) ?"))
            e.TotpSecret = AskTotpSecret(e.TotpSecret);
        e.UpdatedAt = DateTime.UtcNow;
        Persist();
        ConsoleUi.Success("Entrée mise à jour.");
    }

    private void DeleteEntry(string arg)
    {
        var e = Resolve(arg);
        if (!ConsoleUi.Confirm($"Supprimer définitivement « {e.Title} » ?")) return;
        Vault.Entries.Remove(e);
        _lastListing.Remove(e);
        Persist();
        ConsoleUi.Success("Entrée supprimée.");
    }

    private void Copy(string arg)
    {
        var parts = arg.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0) throw new ArgumentException("Usage : copier <n> [id]");
        var e = Resolve(parts[0]);
        bool user = parts.Length > 1 && parts[1].ToLowerInvariant() is "id" or "user";
        var value = user ? e.Username : e.Password;

        if (Clipboard.SetWithAutoClear(value, Vault.ClipboardClearSeconds))
            ConsoleUi.Success($"{(user ? "Identifiant" : "Mot de passe")} copié. Effacement dans {Vault.ClipboardClearSeconds} s.");
        else
            ConsoleUi.Error("Presse-papiers indisponible (Linux : installez xclip, xsel ou wl-clipboard).");
    }

    private void ShowOtp(string arg)
    {
        var e = Resolve(arg);
        if (e.TotpSecret.Length == 0) throw new InvalidOperationException("Pas de 2FA configurée pour cette entrée.");
        var code = Totp.Generate(e.TotpSecret);
        ConsoleUi.WriteLine($"  Code : {code[..3]} {code[3..]}   (expire dans {Totp.SecondsRemaining()} s)", ConsoleColor.Green);
        if (ConsoleUi.Confirm("Copier le code ?", defaultYes: true) && Clipboard.SetWithAutoClear(code, Vault.ClipboardClearSeconds))
            ConsoleUi.Success("Code copié.");
    }

    private void ShowHistory(string arg)
    {
        var e = Resolve(arg);
        if (e.History.Count == 0) { ConsoleUi.Info("Aucun ancien mot de passe."); return; }
        if (!ConsoleUi.Confirm("Afficher les anciens mots de passe en clair ?")) return;
        foreach (var h in e.History)
            Console.WriteLine($"  {h.ChangedAt.ToLocalTime():dd/MM/yyyy HH:mm}  {h.Password}");
    }

    private void GenerateInteractive()
    {
        var pwd = RunGenerator();
        if (pwd is null) return;
        ConsoleUi.WriteLine($"  {pwd}", ConsoleColor.Yellow);
        PrintStrength(pwd);
        if (ConsoleUi.Confirm("Copier dans le presse-papiers ?", defaultYes: true)
            && Clipboard.SetWithAutoClear(pwd, Vault.ClipboardClearSeconds))
            ConsoleUi.Success("Copié.");
    }

    private void Audit()
    {
        if (Vault.Entries.Count == 0) { ConsoleUi.Info("Coffre vide."); return; }
        int issues = 0;

        var weak = Vault.Entries.Where(e => StrengthMeter.Evaluate(e.Password).level < Strength.Moyen).ToList();
        foreach (var e in weak) { ConsoleUi.Warn($"Faible       : {e.Title}"); issues++; }

        var reused = Vault.Entries.Where(e => e.Password.Length > 0)
                                  .GroupBy(e => e.Password)
                                  .Where(g => g.Count() > 1);
        foreach (var g in reused)
        {
            ConsoleUi.Warn($"Réutilisé    : {string.Join(", ", g.Select(e => e.Title))}");
            issues++;
        }

        var old = Vault.Entries.Where(e => e.UpdatedAt < DateTime.UtcNow.AddYears(-1));
        foreach (var e in old) { ConsoleUi.Warn($"> 1 an       : {e.Title}"); issues++; }

        var empty = Vault.Entries.Where(e => e.Password.Length == 0);
        foreach (var e in empty) { ConsoleUi.Warn($"Vide         : {e.Title}"); issues++; }

        if (issues == 0) ConsoleUi.Success("Aucun problème détecté.");
        else ConsoleUi.Info($"{issues} problème(s) détecté(s) sur {Vault.Entries.Count} entrée(s).");
    }

    private void ChangeMaster()
    {
        var current = ConsoleUi.ReadSecret("Mot de passe maître actuel");
        // Vérification via un déchiffrement à blanc avec un second store
        using (var check = new VaultStore(_store.Path))
        {
            if (check.Unlock(current) is null) throw new InvalidOperationException("Mot de passe maître incorrect.");
        }
        var next = AskNewMasterPassword();
        if (next is null) return;
        ConsoleUi.Info("Rechiffrement du coffre…");
        _store.ChangeMasterPassword(Vault, next);
        ConsoleUi.Success("Mot de passe maître changé.");
    }

    private void Settings()
    {
        Vault.AutoLockMinutes = ConsoleUi.PromptInt("Verrouillage auto (minutes, 1-120)", Vault.AutoLockMinutes, 1, 120);
        Vault.ClipboardClearSeconds = ConsoleUi.PromptInt("Effacement presse-papiers (secondes, 5-300)", Vault.ClipboardClearSeconds, 5, 300);
        Persist();
        ConsoleUi.Success("Réglages enregistrés.");
    }

    // ───────────────────────── Utilitaires ─────────────────────────

    private Vault Vault => _vault ?? throw new InvalidOperationException("Coffre verrouillé.");

    private void Persist() => _store.Save(Vault);

    private void Touch() => _lastActivity = DateTime.UtcNow;

    private bool IsAutoLockExpired() =>
        _vault is not null && DateTime.UtcNow - _lastActivity > TimeSpan.FromMinutes(_vault.AutoLockMinutes);

    private void LockVault()
    {
        Clipboard.ClearNow();
        _store.Lock();
        _vault = null;
        _lastListing.Clear();
        ConsoleUi.Info("Coffre verrouillé.");
    }

    private Entry Resolve(string arg)
    {
        if (arg.Length == 0) throw new ArgumentException("Précisez le numéro de l'entrée (voir « liste »).");
        if (_lastListing.Count == 0)
            _lastListing = Vault.Entries.OrderBy(e => e.Title, StringComparer.OrdinalIgnoreCase).ToList();

        if (int.TryParse(arg, out var n))
        {
            if (n < 1 || n > _lastListing.Count) throw new ArgumentException($"Numéro invalide (1-{_lastListing.Count}).");
            return _lastListing[n - 1];
        }

        // Sinon, recherche par titre exact puis partiel
        var exact = Vault.Entries.Where(e => e.Title.Equals(arg, StringComparison.OrdinalIgnoreCase)).ToList();
        if (exact.Count == 1) return exact[0];
        var partial = Vault.Search(arg).ToList();
        if (partial.Count == 1) return partial[0];
        if (partial.Count == 0) throw new ArgumentException($"Aucune entrée ne correspond à « {arg} ».");
        PrintListing(partial);
        throw new ArgumentException("Plusieurs résultats : précisez le numéro.");
    }

    private string AskPasswordOrGenerate()
    {
        var choice = ConsoleUi.Prompt("Mot de passe : (g)énérer ou (s)aisir", "g").ToLowerInvariant();
        if (choice.StartsWith('g'))
        {
            var generated = RunGenerator() ?? throw new ArgumentException("Génération annulée.");
            ConsoleUi.WriteLine($"  Généré : {generated}", ConsoleColor.Yellow);
            PrintStrength(generated);
            return generated;
        }

        while (true)
        {
            var p1 = ConsoleUi.ReadSecret("Mot de passe");
            var p2 = ConsoleUi.ReadSecret("Confirmez");
            if (p1 != p2) { ConsoleUi.Error("Ne correspondent pas."); continue; }
            PrintStrength(p1);
            if (Vault.Entries.Any(e => e.Password == p1 && p1.Length > 0))
                ConsoleUi.Warn("Ce mot de passe est déjà utilisé par une autre entrée.");
            return p1;
        }
    }

    private static string? RunGenerator()
    {
        var mode = ConsoleUi.Prompt("Type : (m)ot de passe ou (p)hrase de passe", "m").ToLowerInvariant();
        if (mode.StartsWith('p'))
        {
            int words = ConsoleUi.PromptInt("Nombre de mots (4-12)", 5, 4, 12);
            return PasswordGenerator.GeneratePassphrase(words);
        }

        var o = new GeneratorOptions { Length = ConsoleUi.PromptInt("Longueur (8-128)", 20, 8, 128) };
        if (!ConsoleUi.Confirm("Options par défaut (a-z A-Z 0-9 symboles) ?", defaultYes: true))
        {
            o.Lowercase = ConsoleUi.Confirm("Minuscules ?", true);
            o.Uppercase = ConsoleUi.Confirm("Majuscules ?", true);
            o.Digits = ConsoleUi.Confirm("Chiffres ?", true);
            o.Symbols = ConsoleUi.Confirm("Symboles ?", true);
            o.ExcludeAmbiguous = ConsoleUi.Confirm("Exclure les caractères ambigus (0/O, 1/l) ?", false);
        }
        return PasswordGenerator.Generate(o);
    }

    private static string AskTotpSecret(string current)
    {
        while (true)
        {
            var s = ConsoleUi.Prompt("Secret 2FA Base32 (vide = aucun)", current.Length > 0 ? "inchangé" : "");
            if (s == "inchangé") return current;
            if (s.Length == 0) return "";
            if (Totp.IsValidSecret(s)) return s.Replace(" ", "").ToUpperInvariant();
            ConsoleUi.Error("Secret Base32 invalide.");
        }
    }

    private static void PrintStrength(string pwd)
    {
        var (level, bits) = StrengthMeter.Evaluate(pwd);
        ConsoleUi.WriteLine($"  Robustesse : {StrengthMeter.Label(level)} (~{bits:0} bits)", StrengthMeter.Color(level));
    }

    private static List<string> ParseTags(string raw) =>
        raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
           .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private static string Trunc(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    private static void TryEraseLines(int count)
    {
        try
        {
            for (int i = 0; i < count; i++)
            {
                Console.SetCursorPosition(0, Console.CursorTop - 1);
                Console.Write(new string(' ', Console.WindowWidth - 1));
                Console.SetCursorPosition(0, Console.CursorTop);
            }
        }
        catch { /* terminal non compatible : on ignore */ }
    }
}
