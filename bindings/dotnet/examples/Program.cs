// Run: dotnet run -- <example>
// where <example> is one of: secretbox, box, box384, box512, secretstream-file, sign, sign257, sign431,
// password-hashing, misc

using DstuCore.Examples;

if (args.Length != 1)
{
    Console.Error.WriteLine("usage: dotnet run -- <secretbox|box|box384|box512|secretstream-file|sign|sign257|sign431|password-hashing|misc>");
    return 1;
}

switch (args[0])
{
    case "secretbox":
        SecretBoxExample.Run();
        break;
    case "box":
        BoxExample.Run();
        break;
    case "box384":
        Box384Example.Run();
        break;
    case "box512":
        Box512Example.Run();
        break;
    case "secretstream-file":
        SecretStreamFileExample.Run();
        break;
    case "sign":
        SignExample.Run();
        break;
    case "sign257":
        Sign257Example.Run();
        break;
    case "sign431":
        Sign431Example.Run();
        break;
    case "password-hashing":
        PasswordHashingExample.Run();
        break;
    case "misc":
        MiscExample.Run();
        break;
    default:
        Console.Error.WriteLine($"unknown example '{args[0]}'");
        return 1;
}

return 0;
