using DstuCore;

namespace DstuCore.Examples;

/// <summary><c>crypto_secretstream</c>: encrypt/decrypt a file incrementally, chunk by chunk, via
/// <see cref="SecretStreamEncryptStream"/>/<see cref="SecretStreamDecryptStream"/> (D-118). The
/// wire format matches <c>uacrypt encrypt</c>/<c>decrypt</c> exactly - a file this writes is
/// decryptable by the <c>uacrypt</c> CLI and vice versa. Neither the plaintext nor the encrypted
/// file is ever whole in memory.</summary>
internal static class SecretStreamFileExample
{
    public static void Run()
    {
        using var key = SecretstreamKey.Generate();

        var tempDir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "dstu-core-example-" + Guid.NewGuid()));
        try
        {
            var plainPath = Path.Combine(tempDir.FullName, "message.txt");
            var encryptedPath = Path.Combine(tempDir.FullName, "message.enc");
            var decryptedPath = Path.Combine(tempDir.FullName, "message.dec");
            using (var writer = new StreamWriter(plainPath))
            {
                for (var i = 0; i < 1000; i++)
                {
                    writer.Write("a message spread across more than one 8 KiB chunk\n");
                }
            }

            using (var input = File.OpenRead(plainPath))
            using (var output = File.Create(encryptedPath))
            using (var enc = new SecretStreamEncryptStream(output, key))
            {
                input.CopyTo(enc);
                enc.Complete();
            }

            // A cut or damaged file shows only when its bad chunk is reached: use the plaintext only
            // after CopyTo returns.
            using (var input = File.OpenRead(encryptedPath))
            using (var dec = new SecretStreamDecryptStream(input, key))
            using (var output = File.Create(decryptedPath))
            {
                dec.CopyTo(output);
            }

            // The example's own check; it does load both files.
            if (!File.ReadAllBytes(decryptedPath).SequenceEqual(File.ReadAllBytes(plainPath)))
            {
                throw new InvalidOperationException("round trip failed");
            }

            var plainSize = new FileInfo(plainPath).Length;
            var encryptedSize = new FileInfo(encryptedPath).Length;
            Console.WriteLine($"{plainSize} bytes -> {encryptedSize} bytes on disk, round-tripped OK");
        }
        finally
        {
            Directory.Delete(tempDir.FullName, recursive: true);
        }
    }
}
