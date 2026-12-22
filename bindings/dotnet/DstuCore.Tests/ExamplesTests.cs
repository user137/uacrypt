using System.Diagnostics;
using DstuCore.Examples;
using Xunit;

namespace DstuCore.Tests;

/// <summary>Every example runs, and the files <see cref="KeysAndFilesExample"/> makes work in the real
/// <c>uacrypt</c> (T-349). The examples are compiled into this project.</summary>
public sealed class ExamplesTests : IDisposable
{
    private static readonly Dictionary<string, Action> Examples = new()
    {
        ["secretbox"] = SecretBoxExample.Run,
        ["box"] = BoxExample.Run,
        ["box384"] = Box384Example.Run,
        ["box512"] = Box512Example.Run,
        ["secretstream-file"] = SecretStreamFileExample.Run,
        ["keys-and-files"] = () => KeysAndFilesExample.Run(),
        ["sign"] = SignExample.Run,
        ["sign257"] = Sign257Example.Run,
        ["sign431"] = Sign431Example.Run,
        ["password-hashing"] = PasswordHashingExample.Run,
        ["misc"] = MiscExample.Run,
    };

    private static readonly string[] UacryptCandidates =
        ["debug/uacrypt.exe", "release/uacrypt.exe", "debug/uacrypt", "release/uacrypt"];

    private readonly string _dir = Directory.CreateTempSubdirectory("dstu-core-examples-").FullName;

    public static TheoryData<string> Names => new(Examples.Keys);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Theory]
    [MemberData(nameof(Names))]
    public void ExampleRuns(string name) => Examples[name]();

    [Fact]
    public void UacryptAcceptsTheFilesOfKeysAndFiles()
    {
        var uacrypt = UacryptCandidates
            .Select(name => Path.Combine(RepoRoot.Path, "target", name))
            .FirstOrDefault(File.Exists);
        if (uacrypt is null)
        {
            Assert.Null(Environment.GetEnvironmentVariable("CI")); // CI must build uacrypt first
            return;
        }

        KeysAndFilesExample.Run(_dir);
        File.WriteAllText(Path.Combine(_dir, "pw.txt"), "correct horse battery staple\n");
        foreach (var line in new[]
                 {
                     "decrypt --key symmetric.key --in report.enc --out report.1",
                     "decrypt --passphrase-file pw.txt --in report.pass --out report.2",
                     "box-open --key box-secret.key --in report.box --out report.3",
                     "verify --key sign-public.key --in report.bin --sig report.sig",
                 })
        {
            var start = new ProcessStartInfo(uacrypt, line)
            {
                WorkingDirectory = _dir,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            using var process = Process.Start(start)!;
            var error = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, $"{line}: {error}");
        }

        var report = File.ReadAllBytes(Path.Combine(_dir, "report.bin"));
        foreach (var name in new[] { "report.1", "report.2", "report.3", "report.from-pass", "report.from-box" })
        {
            Assert.True(File.ReadAllBytes(Path.Combine(_dir, name)).AsSpan().SequenceEqual(report), name);
        }

        Assert.Empty(Directory.GetFiles(_dir, "*.part"));
        if (!OperatingSystem.IsWindows())
        {
            foreach (var name in new[] { "symmetric.key", "report.from-pass" })
            {
                Assert.Equal(
                    UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    File.GetUnixFileMode(Path.Combine(_dir, name)));
            }
        }
    }

    [Theory]
    [InlineData("symmetric.key")]
    [InlineData("report.from-pass.part")]
    public void KeysAndFilesNeverReplacesAFile(string name)
    {
        var file = Path.Combine(_dir, name);
        File.WriteAllText(file, "already here");
        Assert.Throws<IOException>(() => KeysAndFilesExample.Run(_dir));
        Assert.Equal("already here", File.ReadAllText(file));
    }
}
