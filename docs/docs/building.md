---
uid: building
---

# Building the Library from source

The library is built using the .NET SDK, and can be built on Windows, Linux, and MacOS.

The `net462`, `net472` and `net48` targets are only built on Windows. On Linux and macOS the build covers
`netstandard2.0`, `netstandard2.1`, `net8.0` and `net10.0`.

## Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/download) or later (see `global.json`)
- [Git](https://git-scm.com/downloads)
- [Visual Studio Code](https://code.visualstudio.com/) or your favorite editor (VSCode / Visual Studio / Rider / etc)

## Getting the source

Clone the repository using git:

```bash
git clone git@github.com:BcryptNet/bcrypt.net.git
```

## Building the library

Navigate to the root of the repository and run the following command:

```bash
dotnet build
```

## Tests

You can run the tests from the main folder by typing `dotnet test`
Running `TestGenerateSaltWithMaxWorkFactor` will take significant time.
