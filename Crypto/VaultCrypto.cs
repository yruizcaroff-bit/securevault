using System.Security.Cryptography;

namespace SecureVault.Crypto;

/// <summary>
/// Primitives cryptographiques :
///  - dérivation de clé : PBKDF2-HMAC-SHA256 (600 000 itérations, sel aléatoire de 32 octets)
///  - chiffrement authentifié : AES-256-GCM (nonce de 12 octets, tag de 16 octets)
/// </summary>
public static class VaultCrypto
{
    public const int KeySize = 32;      // 256 bits
    public const int SaltSize = 32;
    public const int NonceSize = 12;    // recommandé pour GCM
    public const int TagSize = 16;
    public const int DefaultIterations = 600_000; // recommandation OWASP 2023 pour PBKDF2-SHA256

    public static byte[] RandomBytes(int length) => RandomNumberGenerator.GetBytes(length);

    public static byte[] DeriveKey(string masterPassword, byte[] salt, int iterations)
    {
        return Rfc2898DeriveBytes.Pbkdf2(masterPassword, salt, iterations, HashAlgorithmName.SHA256, KeySize);
    }

    /// <summary>Chiffre <paramref name="plaintext"/>. Les données associées (en-tête) sont authentifiées mais non chiffrées.</summary>
    public static (byte[] nonce, byte[] ciphertext, byte[] tag) Encrypt(byte[] key, byte[] plaintext, byte[] associatedData)
    {
        var nonce = RandomBytes(NonceSize);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        return (nonce, ciphertext, tag);
    }

    /// <summary>Déchiffre et vérifie l'intégrité. Lève <see cref="CryptographicException"/> si la clé est fausse ou le fichier modifié.</summary>
    public static byte[] Decrypt(byte[] key, byte[] nonce, byte[] ciphertext, byte[] tag, byte[] associatedData)
    {
        var plaintext = new byte[ciphertext.Length];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        return plaintext;
    }

    public static void Wipe(byte[]? data)
    {
        if (data is not null) CryptographicOperations.ZeroMemory(data);
    }
}
