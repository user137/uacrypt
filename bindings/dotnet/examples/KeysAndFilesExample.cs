using System.Text;
using DstuCore;

namespace DstuCore.Examples;

/// <summary>Four jobs with real files: keep a key in a file, encrypt with a passphrase, encrypt to a
/// public key, sign a large file. No file is ever whole in memory, and <c>uacrypt</c> can use every
/// file made here.</summary>
internal static class KeysAndFilesExample
{
    /// <summary><paramref name="directory"/> is an empty directory to leave the files in; without it
    /// the example uses a temporary one.</summary>
    public static void Run(string? directory = null)
    {
        if (directory is not null)
        {
            RunIn(directory);
            return;
        }

        var tempDir = Directory.CreateTempSubdirectory("dstu-core-example-");
        try
        {
            RunIn(tempDir.FullName);
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    private static void RunIn(string directory)
    {
        var report = Path.Combine(directory, "report.bin");
        using (var writer = new StreamWriter(report))
        {
            for (var number = 0; number <= 20000; number++)
            {
                writer.Write($"line {number:D5} of a report\n");
            }
        }

        KeyInAFile(directory, report);
        Passphrase(directory, report);
        ToAPublicKey(directory, report);
        SignALargeFile(directory, report);
    }

    private static FileStream CreatePrivate(string path)
    {
        // CreateNew never replaces a file that is already there. Only the owner can read the new one;
        // on Windows there is no such mode, and the rights come from the folder.
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(path, options);
    }

    private static void SaveKey(string path, string kind, byte[] key)
    {
        using var file = CreatePrivate(path);
        file.Write(KeyLine.Encode(kind, key));
    }

    /// <summary>Refuses a damaged file and a key of another kind.</summary>
    private static byte[] LoadKey(string path, string kind) => KeyLine.Decode(kind, File.ReadAllBytes(path));

    private static void CopyInto(SecretStreamEncryptStream encryptor, string source)
    {
        using var input = File.OpenRead(source);
        input.CopyTo(encryptor);
        // Writes the last chunk: without it nobody can decrypt the file.
        encryptor.Complete();
    }

    /// <summary>A cut or damaged file shows only when its bad chunk is reached, so the plaintext gets
    /// its real name after the last chunk is checked.</summary>
    private static void SaveDecrypted(SecretStreamDecryptStream decryptor, string target)
    {
        var part = target + ".part";
        var output = CreatePrivate(part);
        try
        {
            using (output)
            {
                decryptor.CopyTo(output);
            }

            File.Move(part, target, overwrite: true);
        }
        finally
        {
            File.Delete(part);
        }
    }

    private static void KeyInAFile(string directory, string report)
    {
        var keyFile = Path.Combine(directory, "symmetric.key");
        using (var generated = SecretstreamKey.Generate())
        {
            SaveKey(keyFile, "symmetric", generated.ToBytes());
        }

        using var key = SecretstreamKey.FromBytes(LoadKey(keyFile, "symmetric"));
        using var output = File.Create(Path.Combine(directory, "report.enc"));
        using var encryptor = new SecretStreamEncryptStream(output, key);
        CopyInto(encryptor, report);
        Console.WriteLine("saved a key, loaded it and encrypted a file with it");
    }

    private static void Passphrase(string directory, string report)
    {
        // Each side runs Argon2id once: about a second and 256 MiB of memory.
        var secret = Encoding.UTF8.GetBytes("correct horse battery staple");
        var encrypted = Path.Combine(directory, "report.pass");
        using (var output = File.Create(encrypted))
        using (var encryptor = SecretStreamEncryptStream.ForPassphrase(output, secret))
        {
            CopyInto(encryptor, report);
        }

        using var input = File.OpenRead(encrypted);
        using var decryptor = SecretStreamDecryptStream.ForPassphrase(input, secret);
        SaveDecrypted(decryptor, Path.Combine(directory, "report.from-pass"));
        Console.WriteLine("encrypted and decrypted a file with a passphrase");
    }

    private static void ToAPublicKey(string directory, string report)
    {
        var secretKeyFile = Path.Combine(directory, "box-secret.key");
        var publicKeyFile = Path.Combine(directory, "box-public.key");
        using (var generated = Box384SecretKey.Generate())
        using (var derived = generated.PublicKey())
        {
            SaveKey(secretKeyFile, "box384-secret", generated.ToBytes());
            SaveKey(publicKeyFile, "box384-public", derived.ToBytes());
        }

        // The sender needs the public key only.
        var encrypted = Path.Combine(directory, "report.box");
        using (var publicKey = Box384PublicKey.FromBytes(LoadKey(publicKeyFile, "box384-public")))
        using (var output = File.Create(encrypted))
        using (var encryptor = SecretStreamEncryptStream.ForBox384(output, publicKey))
        {
            CopyInto(encryptor, report);
        }

        using var secretKey = Box384SecretKey.FromBytes(LoadKey(secretKeyFile, "box384-secret"));
        using var input = File.OpenRead(encrypted);
        using var decryptor = SecretStreamDecryptStream.ForBox384(input, secretKey);
        SaveDecrypted(decryptor, Path.Combine(directory, "report.from-box"));
        Console.WriteLine("encrypted a file to a public key and decrypted it with the secret key");
    }

    private static byte[] HashFile(string path)
    {
        using var hasher = new Kupyna256Hasher();
        using var input = File.OpenRead(path);
        var buffer = new byte[64 * 1024];
        int read;
        while ((read = input.Read(buffer)) > 0)
        {
            // Only the bytes this read gave: the rest of the buffer is old data.
            hasher.Update(buffer[..read]);
        }

        return hasher.Finalize();
    }

    private static void SignALargeFile(string directory, string report)
    {
        using var signingKey = SigningKey257.Generate();
        using var verifyingKey = signingKey.VerifyingKey();
        SaveKey(Path.Combine(directory, "sign-secret.key"), "sign257-secret", signingKey.ToBytes());
        SaveKey(Path.Combine(directory, "sign-public.key"), "sign257-public", verifyingKey.ToBytes());

        var signature = signingKey.SignDigest(HashFile(report));
        File.WriteAllBytes(Path.Combine(directory, "report.sig"), signature);

        if (!verifyingKey.VerifyDigest(HashFile(report), signature))
        {
            throw new InvalidOperationException("the signature does not match the file");
        }

        Console.WriteLine("hashed a file in parts, signed the hash and verified the signature");
    }
}
