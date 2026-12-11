---
uid: common-topics
---

# Common Topics

## Secure String / In memory secrets / protection against memory dumps or RAM attacks

V5 provides methods allowing you to reduce the amount of time data is in memory through both the zeroing of buffers when the data is no longer required and the reduction of the number of copies of the data in memory and a reduction in the amount of time any data spends in heap.

### Span overloads

`BCrypt.HashPassword` accepts the password as a `ReadOnlySpan<char>`, as does `BCrypt.Verify` on .NET 8 and later. If you
already hold the password in a buffer you can clear, pass it as a span so the library doesn't need its own `string` copy.
The library zeroes its internal buffers once it's finished with them.

### BCryptSafeString

`BCryptSafeString` hashes and verifies passwords held in a `SecureString`. It produces and checks ordinary bcrypt hashes,
interchangeable with `BCrypt.HashPassword` and `BCrypt.Verify`.

```csharp
using System.Security;
using BCryptNet;

SecureString password = GetPasswordFromUser();

string hash = BCryptSafeString.HashPassword(password);            // default work factor
string stronger = BCryptSafeString.HashPassword(password, 12);    // explicit work factor
bool isValid = BCryptSafeString.Verify(password, hash);
```

Microsoft discourages `SecureString` in new code: on .NET Core and later it isn't encrypted in memory on non-Windows
platforms, and most code that consumes it has to convert it to a `string` anyway. Only use `BCryptSafeString` if your
password already arrives as a `SecureString`.

Refs:

* [.net Remarks on SecureString](https://learn.microsoft.com/en-us/dotnet/fundamentals/runtime-libraries/system-security-securestring)
* [Dotnet Design Conversation around replacing SecureString](https://github.com/dotnet/designs/pull/147)
* [Microsoft Docs on SecureString](https://learn.microsoft.com/en-us/dotnet/api/system.security.securestring)

Relevant .net Code

* [NetworkCredential.cs](https://github.com/dotnet/runtime/blob/main/src/libraries/System.Net.Primitives/src/System/Net/NetworkCredential.cs#L104)
* [SecureString.cs](https://github.com/dotnet/runtime/blob/main/src/libraries/System.Private.CoreLib/src/System/Security/SecureString.cs)

Related Issues

* <https://github.com/BcryptNet/bcrypt.net/issues/83>
* <https://github.com/dotnet/runtime/issues/118484#issuecomment-3165098658>
