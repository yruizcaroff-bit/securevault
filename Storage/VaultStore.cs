using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureVault.Crypto;
using SecureVault.Models;

namespace SecureVault.Storage;

/// <summary>
/// Lecture / écriture du fichier coffre.
/// Format (JSON) :
/// { "format": "SecureVault", "version": 1, "kdf": "PBKDF2-SHA256", "iterations": N,
///   "salt": b64, "nonce": b64, "tag": b64, "data": b64 }
/// L'en-tête (format, version, kdf, itérations, sel) est authentifié par GCM :
/// toute modification du fichier fait échouer le déchiffrement.
/// </summary>
public sealed class VaultStore : IDisposable
{
    private const string FormatName = "SecureVault";
    private const int FormatVersion = 1;

    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = false };

    private readonly string _path;
    private byte[]? _key;
    private byte[] _salt = Array.Empty<byte>();
    private int _iterations = VaultCrypto.DefaultIterations;

    public VaultStore(string path) => _path = path;

    public string Path => _path;
    public bool Exists => File.Exists(_path);
    public bool IsUnlocked => _key is not null;

    private sealed class VaultFile
    {
        public string Format { get; set; } = FormatName;
        public int Version { get; set; } = FormatVersion;
        public string Kdf { get; set; } = "PBKDF2-SHA256";
        public int Iterations { get; set; }
        public string Salt { get; set; } = "";
        public string Nonce { get; set; } = "";
        public string Tag { get; set; } = "";
        public string Data { get; set; } = "";
    }

    /// <summary>Crée un nouveau coffre vide protégé par <paramref name="masterPassword"/>.</summary>
    public Vault Create(string masterPassword)
    {
        if (Exists) throw new InvalidOperationException("Un coffre existe déjà à cet emplacement.");
        SetNewKey(masterPassword);
        var vault = new Vault();
        Save(vault);
        return vault;
    }

    /// <summary>Déverrouille le coffre. Retourne null si le mot de passe est incorrect.</summary>
    public Vault? Unlock(string masterPassword)
    {
        var file = ReadFile();
        var salt = Convert.FromBase64String(file.Salt);
        var key = VaultCrypto.DeriveKey(masterPassword, salt, file.Iterations);
        byte[]? plain = null;
        try
        {
            plain = VaultCrypto.Decrypt(key,
                Convert.FromBase64String(file.Nonce),
                Convert.FromBase64String(file.Data),
                Convert.FromBase64String(file.Tag),
                BuildAssociatedData(file.Iterations, salt));

            var vault = JsonSerializer.Deserialize<Vault>(plain, JsonOpts) ?? new Vault();
            _key = key;
            _salt = salt;
            _iterations = file.Iterations;
            return vault;
        }
        catch (CryptographicException)
        {
            VaultCrypto.Wipe(key);
            return null;
        }
        finally
        {
            VaultCrypto.Wipe(plain);
        }
    }

    /// <summary>Chiffre et enregistre le coffre (écriture atomique + sauvegarde .bak).</summary>
    public void Save(Vault vault)
    {
        if (_key is null) throw new InvalidOperationException("Coffre verrouillé.");

        var plain = JsonSerializer.SerializeToUtf8Bytes(vault, JsonOpts);
        try
        {
            var (nonce, cipher, tag) = VaultCrypto.Encrypt(_key, plain, BuildAssociatedData(_iterations, _salt));
            var file = new VaultFile
            {
                Iterations = _iterations,
                Salt = Convert.ToBase64String(_salt),
                Nonce = Convert.ToBase64String(nonce),
                Tag = Convert.ToBase64String(tag),
                Data = Convert.ToBase64String(cipher)
            };

            var dir = System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(_path))!;
            Directory.CreateDirectory(dir);

            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(file, new JsonSerializerOptions { WriteIndented = true }));
            RestrictPermissions(tmp);

            if (File.Exists(_path))
                File.Copy(_path, _path + ".bak", overwrite: true);
            File.Move(tmp, _path, overwrite: true);
            if (File.Exists(_path + ".bak")) RestrictPermissions(_path + ".bak");
        }
        finally
        {
            VaultCrypto.Wipe(plain);
        }
    }

    /// <summary>Change le mot de passe maître (nouveau sel, nouvelle clé) et réenregistre le coffre.</summary>
    public void ChangeMasterPassword(Vault vault, string newMasterPassword)
    {
        if (_key is null) throw new InvalidOperationException("Coffre verrouillé.");
        SetNewKey(newMasterPassword);
        Save(vault);
    }

    public void Lock()
    {
        VaultCrypto.Wipe(_key);
        _key = null;
    }

    public void Dispose() => Lock();

    private void SetNewKey(string masterPassword)
    {
        VaultCrypto.Wipe(_key);
        _salt = VaultCrypto.RandomBytes(VaultCrypto.SaltSize);
        _iterations = VaultCrypto.DefaultIterations;
        _key = VaultCrypto.DeriveKey(masterPassword, _salt, _iterations);
    }

    private VaultFile ReadFile()
    {
        var json = File.ReadAllText(_path);
        var file = JsonSerializer.Deserialize<VaultFile>(json)
                   ?? throw new InvalidDataException("Fichier coffre illisible.");
        if (file.Format != FormatName || file.Version != FormatVersion)
            throw new InvalidDataException("Format de coffre non reconnu.");
        if (file.Iterations < 100_000)
            throw new InvalidDataException("Paramètres de dérivation trop faibles (fichier altéré ?).");
        return file;
    }

    private static byte[] BuildAssociatedData(int iterations, byte[] salt)
    {
        var header = $"{FormatName}|v{FormatVersion}|PBKDF2-SHA256|{iterations}|{Convert.ToBase64String(salt)}";
        return Encoding.UTF8.GetBytes(header);
    }

    private static void RestrictPermissions(string path)
    {
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite); // chmod 600
    }
}
