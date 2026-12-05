using System.Security.Cryptography;

namespace SecureVault.Crypto;

/// <summary>Générateur de codes TOTP (RFC 6238), compatible Google Authenticator / Authy.</summary>
public static class Totp
{
    public static string Generate(string base32Secret, DateTimeOffset? now = null, int digits = 6, int period = 30)
    {
        var key = Base32Decode(base32Secret);
        long counter = (now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() / period;

        var counterBytes = BitConverter.GetBytes(counter);
        if (BitConverter.IsLittleEndian) Array.Reverse(counterBytes);

        var hash = HMACSHA1.HashData(key, counterBytes);
        int offset = hash[^1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24)
                   | (hash[offset + 1] << 16)
                   | (hash[offset + 2] << 8)
                   | hash[offset + 3];

        int otp = binary % (int)Math.Pow(10, digits);
        CryptographicOperations.ZeroMemory(key);
        return otp.ToString().PadLeft(digits, '0');
    }

    public static int SecondsRemaining(int period = 30) =>
        period - (int)(DateTimeOffset.UtcNow.ToUnixTimeSeconds() % period);

    public static bool IsValidSecret(string secret)
    {
        try { return Base32Decode(secret).Length > 0; }
        catch (FormatException) { return false; }
    }

    private static byte[] Base32Decode(string input)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var clean = input.Trim().Replace(" ", "").Replace("-", "").TrimEnd('=').ToUpperInvariant();
        var output = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bits = 0;
        foreach (char c in clean)
        {
            int val = alphabet.IndexOf(c);
            if (val < 0) throw new FormatException($"Caractère Base32 invalide : '{c}'");
            buffer = (buffer << 5) | val;
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)(buffer >> (bits - 8)));
                bits -= 8;
            }
        }
        return output.ToArray();
    }
}
