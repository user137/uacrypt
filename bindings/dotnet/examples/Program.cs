// Run: dotnet run -- <example> [a directory for keys-and-files to leave its files in]
// where <example> is one of: secretbox, box, box384, box512, secretstream-file, keys-and-files, sign, sign257, sign431,
// password-hashing, misc

using DstuCore.Examples;

if (args.Length != 1 && (args.Length != 2 || args[0] != "keys-and-files"))
{
    Console.Error.WriteLine("usage: dotnet run -- <secretbox|box|box384|box512|secretstream-file|keys-and-files|sign|sign257|sign431|password-hashing|misc> [directory]");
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
    case "keys-and-files":
        KeysAndFilesExample.Run(args.ElementAtOrDefault(1));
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
