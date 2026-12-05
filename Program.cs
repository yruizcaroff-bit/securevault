using System.Text;
using SecureVault;

Console.OutputEncoding = Encoding.UTF8;

// Emplacement du coffre : --vault <chemin>, sinon variable SECUREVAULT_PATH, sinon ~/.securevault/vault.json
string? path = null;
for (int i = 0; i < args.Length; i++)
{
    if (args[i] is "--vault" or "-v" && i + 1 < args.Length) path = args[++i];
    else if (args[i] is "--help" or "-h")
    {
        Console.WriteLine("Usage : securevault [--vault <chemin>]");
        return 0;
    }
}

path ??= Environment.GetEnvironmentVariable("SECUREVAULT_PATH");
path ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".securevault", "vault.json");

return new App(path).Run();
