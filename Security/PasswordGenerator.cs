using System.Security.Cryptography;
using System.Text;

namespace SecureVault.Security;

public sealed class GeneratorOptions
{
    public int Length { get; set; } = 20;
    public bool Lowercase { get; set; } = true;
    public bool Uppercase { get; set; } = true;
    public bool Digits { get; set; } = true;
    public bool Symbols { get; set; } = true;
    /// <summary>Exclut les caractères ambigus (0/O, 1/l/I…).</summary>
    public bool ExcludeAmbiguous { get; set; } = false;
}

/// <summary>Générateur de mots de passe et de phrases de passe basé sur un CSPRNG.</summary>
public static class PasswordGenerator
{
    private const string Lower = "abcdefghijklmnopqrstuvwxyz";
    private const string Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Numbers = "0123456789";
    private const string Special = "!@#$%^&*()-_=+[]{};:,.<>?/~";
    private const string Ambiguous = "0O1lI|`'\"";

    public static string Generate(GeneratorOptions o)
    {
        var sets = new List<string>();
        if (o.Lowercase) sets.Add(Lower);
        if (o.Uppercase) sets.Add(Upper);
        if (o.Digits) sets.Add(Numbers);
        if (o.Symbols) sets.Add(Special);
        if (sets.Count == 0) throw new ArgumentException("Au moins un jeu de caractères doit être activé.");

        if (o.ExcludeAmbiguous)
            sets = sets.Select(s => new string(s.Where(c => !Ambiguous.Contains(c)).ToArray())).ToList();

        if (o.Length < sets.Count) throw new ArgumentException($"Longueur minimale : {sets.Count}.");

        var all = string.Concat(sets);
        var chars = new char[o.Length];

        // Garantit au moins un caractère de chaque jeu activé.
        for (int i = 0; i < sets.Count; i++)
            chars[i] = sets[i][RandomNumberGenerator.GetInt32(sets[i].Length)];
        for (int i = sets.Count; i < o.Length; i++)
            chars[i] = all[RandomNumberGenerator.GetInt32(all.Length)];

        // Mélange de Fisher-Yates avec un aléa cryptographique.
        for (int i = chars.Length - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }
        return new string(chars);
    }

    // Petite liste de mots (français, sans accents) pour les phrases de passe.
    private static readonly string[] Words =
    {
        "abeille","acier","agrume","aigle","album","algue","amande","ancre","anguille","arbre","argile","astre",
        "atlas","aube","avion","badge","baleine","balcon","bambou","banane","barque","bateau","berger","biscuit",
        "bison","blizzard","bougie","boussole","brique","brume","cactus","cadran","camion","canard","canyon","carte",
        "castor","cerise","chalet","chameau","chandail","chardon","chateau","citron","clavier","colibri","comete","corail",
        "cristal","cyclone","dauphin","desert","diamant","domino","dragon","dune","eclair","ecureuil","embruns","encre",
        "epice","etoile","faucon","fenetre","fjord","flamant","foret","fusee","galaxie","gazelle","geyser","girafe",
        "glacier","gondole","granit","grenade","griffon","guitare","hamac","harpe","herisson","hibou","horizon","iceberg",
        "igloo","jaguar","jardin","jasmin","jungle","kayak","koala","lagune","lanterne","lavande","lemurien","licorne",
        "lotus","loutre","lumiere","lynx","magnolia","manchot","mangue","marmotte","meteore","miroir","mistral","moulin",
        "nebuleuse","nenuphar","noisette","nuage","oasis","ocean","olivier","orage","orchidee","ouragan","panda","papaye",
        "papillon","pelican","phare","pinceau","piment","planete","plume","pollen","prairie","quartz","radeau","raisin",
        "renard","requin","rivage","rocher","rubis","sable","safran","saphir","satellite","saule","sequoia","sirocco",
        "soleil","tambour","tempete","tigre","tonnerre","topaze","torrent","toucan","tournesol","tulipe","tundra","vague",
        "vanille","velours","verger","volcan","voilier","yacht","zebre","zenith","zephyr","glycine","pirogue","menhir"
    };

    /// <summary>Phrase de passe façon « diceware » : mots aléatoires + un chiffre.</summary>
    public static string GeneratePassphrase(int wordCount = 5, string separator = "-")
    {
        var sb = new StringBuilder();
        for (int i = 0; i < wordCount; i++)
        {
            if (i > 0) sb.Append(separator);
            var w = Words[RandomNumberGenerator.GetInt32(Words.Length)];
            // Majuscule sur un mot sur deux pour ajouter un peu d'entropie
            sb.Append(RandomNumberGenerator.GetInt32(2) == 0 ? w : char.ToUpperInvariant(w[0]) + w[1..]);
        }
        sb.Append(separator).Append(RandomNumberGenerator.GetInt32(10, 100));
        return sb.ToString();
    }
}
