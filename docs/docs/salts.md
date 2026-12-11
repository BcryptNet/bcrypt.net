---
uid: salts
---

# Salts and work factor

## Salts

Every bcrypt hash includes a random 128-bit salt, so two users with the same password get different hashes. The salt is
stored in the hash string itself, alongside the revision and work factor, so you don't need to store it separately.

`HashPassword` generates a salt for you from a cryptographically secure random number generator. Overloads that take a salt
exist for compatibility, but you should let the library generate it.

## Work factor

The salt also records the work factor (cost): bcrypt runs 2^cost rounds of its key setup. The default is 11, which matches
the default across most implementations and is currently viewed as a good level of security/risk.

To save you the maths a small table covering the iterations is provided below. The minimum allowed in this library is 4 for compatibility, the maximum is 31 (at 31 your processor will be wishing for death).

| Cost | Iterations |
| ---: | ---: |
| 8 | 256 |
| 9 | 512 |
| 10 | 1,024 |
| 11 | 2,048 |
| 12 | 4,096 |
| 13 | 8,192 |
| 14 | 16,384 |
| 15 | 32,768 |
| 16 | 65,536 |
| 17 | 131,072 |
| 18 | 262,144 |
| 19 | 524,288 |
| 20 | 1,048,576 |
| 21 | 2,097,152 |
| 22 | 4,194,304 |
| 23 | 8,388,608 |
| 24 | 16,777,216 |
| 25 | 33,554,432 |
| 26 | 67,108,864 |
| 27 | 134,217,728 |
| 28 | 268,435,456 |
| 29 | 536,870,912 |
| 30 | 1,073,741,824 |
| 31 | 2,147,483,648 |

and a simple benchmark you can run by creating a console program, adding this BCrypt Library and using this code.

```csharp
    var cost = 16;
    var timeTarget = 100; // Milliseconds
    long timeTaken;
    do
    {
        var sw = Stopwatch.StartNew();

        BCrypt.HashPassword("RwiKnN>9xg3*C)1AZl.)y8f_:GCz,vt3T]PI", workFactor: cost);

        sw.Stop();
        timeTaken = sw.ElapsedMilliseconds;

        cost -= 1;

    } while ((timeTaken) >= timeTarget);

    Console.WriteLine("Appropriate Cost Found: " + (cost + 1));
    Console.ReadLine();
```

This will start at 16 which is `65,536 iterations` and reduce the cost until the time target is reached.
It's up to you what you consider an allowable time, but if it’s below the default of 11, I’d seriously advise leaving it
at 11 and maybe investing in a larger server package.
