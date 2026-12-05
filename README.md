# SecureVault — gestionnaire de mots de passe en C#

Gestionnaire de mots de passe en ligne de commande (.NET 8), sans aucune dépendance externe.

## Fonctionnalités

- Coffre chiffré **AES-256-GCM** (chiffrement + intégrité), clé dérivée du mot de passe maître par **PBKDF2-HMAC-SHA256, 600 000 itérations**, sel aléatoire de 32 octets
- En-tête du fichier authentifié : toute modification (même du nombre d'itérations) fait échouer le déverrouillage
- Entrées : titre, identifiant, mot de passe, URL, tags, notes, secret 2FA
- **Générateur** de mots de passe (CSPRNG, options de jeux de caractères, exclusion des caractères ambigus) et de **phrases de passe**
- **Codes 2FA TOTP** (RFC 6238, compatibles Google Authenticator)
- **Audit** : mots de passe faibles, réutilisés, vides ou de plus d'un an
- Historique des 5 derniers mots de passe par entrée
- Copie dans le presse-papiers avec **effacement automatique**
- **Verrouillage automatique** après inactivité, délai croissant après une erreur de mot de passe maître
- Changement du mot de passe maître (nouveau sel, rechiffrement)
- Écriture atomique + sauvegarde `.bak`, permissions `600` sous Linux/macOS
- Clé effacée de la mémoire au verrouillage

## Lancer

```bash
dotnet run                                  # coffre par défaut : ~/.securevault/vault.json
dotnet run -- --vault D:\coffre\vault.json  # autre emplacement
```

Exécutable autonome :

```bash
dotnet publish -c Release -r win-x64 --self-contained -p:PublishSingleFile=true
# ou linux-x64 / osx-arm64
```

Presse-papiers sous Linux : installer `xclip`, `xsel` ou `wl-clipboard`.

## Commandes

| Commande | Rôle |
|---|---|
| `liste [tag]` | Liste les entrées |
| `chercher <texte>` | Recherche (titre, identifiant, URL, tags) |
| `ajouter` | Nouvelle entrée |
| `voir <n>` | Détails (mot de passe masqué par défaut) |
| `modifier <n>` / `supprimer <n>` | Modifier / supprimer |
| `copier <n> [id]` | Copie le mot de passe (ou l'identifiant) |
| `otp <n>` | Code 2FA |
| `historique <n>` | Anciens mots de passe |
| `generer` | Générateur |
| `audit` | Contrôle de sécurité |
| `maitre` | Change le mot de passe maître |
| `reglages` | Délais de verrouillage et de presse-papiers |
| `verrouiller` / `quitter` | Verrouille / quitte |

`<n>` est le numéro affiché par la dernière liste, ou un morceau du titre (`voir github`).

## Architecture

```
Program.cs                  Point d'entrée, arguments
App.cs                      Shell interactif et commandes
Models/                     Entry, Vault
Crypto/VaultCrypto.cs       PBKDF2 + AES-GCM
Crypto/Totp.cs              Codes 2FA (RFC 6238)
Storage/VaultStore.cs       Format du fichier, sauvegarde atomique
Security/                   Générateur, évaluation de robustesse
UI/                         Saisie masquée, presse-papiers
```

## Limites connues (projet pédagogique)

- Les chaînes .NET sont immuables : les mots de passe déchiffrés restent en mémoire jusqu'au passage du ramasse-miettes. Seule la clé (`byte[]`) est effacée de façon fiable.
- L'estimation de robustesse est une heuristique (entropie selon les jeux de caractères), pas un équivalent de zxcvbn.
- Le mot de passe maître ne peut pas être récupéré : il n'existe aucune porte dérobée.
