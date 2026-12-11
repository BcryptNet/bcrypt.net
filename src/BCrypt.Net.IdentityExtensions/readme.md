# BCrypt.Net.IdentityExtensions

A bcrypt `IPasswordHasher<TUser>` for ASP.NET Core Identity, built on
[BCrypt.Net-Next](https://www.nuget.org/packages/BCrypt.Net-Next). It targets `net8.0` and `net10.0`.

## Install

```shell
dotnet add package BCrypt.Net.IdentityExtensions
```

## Register

```csharp
using BCryptNet.IdentityExtensions;

builder.Services.AddIdentity<IdentityUser, IdentityRole>()
    .AddEntityFrameworkStores<AppDbContext>();

builder.Services.UseBcrypt<IdentityUser>(o =>
{
    o.WorkFactor = 12;
    o.RehashPasswords = true; // re-hash hashes below WorkFactor on login
});
```

Or bind the options from configuration:

```csharp
builder.Services.Configure<BCryptHasherOptions>(builder.Configuration.GetSection("BCrypt"));
builder.Services.UseBcrypt<IdentityUser>();
```

The options are validated at startup, and changes apply without a restart.

## Existing hashes

- **Identity's built-in hasher:** existing Identity (v2 and v3) hashes still verify. They return `SuccessRehashNeeded`,
  so Identity re-hashes each password with bcrypt on the user's next successful login.
- **Your own BCrypt.Net v4 hasher:** plain bcrypt hashes verify with the default options. Hashes from v4's
  `EnhancedHashPassword` need a scheme tag added before they verify; see the adoption guide below.

## Enhanced (pre-hashed) bcrypt

Set `PreHash` to hash new passwords with SHA2 (`Sha2`) or HMAC-SHA3 with a secret key (`HmacSha3`), so passwords longer
than bcrypt's 72-byte limit count in full. `PreviousPreHashes` lists the schemes existing hashes use; they're re-hashed
with the current scheme on login.

## Documentation

- [ASP.NET Core Identity in v5](https://bcryptnet.chrismckee.uk/docs/identityExtensionsAdoption.html): adopting the package
- [ASP.NET Core Identity](https://bcryptnet.chrismckee.uk/docs/identity.html): all options, configuration binding and HMAC key rotation
- [Releases](https://bcryptnet.chrismckee.uk/docs/releases.html)

Licensed under the [MIT licence](https://github.com/BcryptNet/bcrypt.net/blob/main/licence.txt).
