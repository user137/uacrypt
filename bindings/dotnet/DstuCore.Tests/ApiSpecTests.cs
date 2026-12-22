using System.Reflection;
using System.Text;
using System.Text.Json;
using DstuCore;
using Xunit;

namespace DstuCore.Tests;

/// <summary>T-335/D-276: this binding against the shared API spec
/// (<c>crates/dstu-core/tests/vectors/api/</c>): every operation and constant exists under its spec
/// name, every old name still works but is <c>[Obsolete]</c>, and every behavior case gives the
/// spec's outcome and error category (<c>docs/api-spec.md</c>). Keys are objects here, so each
/// operation a case uses is one entry of <see cref="Ops"/>, taking and returning raw bytes. Mirrors
/// <c>bindings/python/tests/test_api_spec.py</c>.</summary>
public sealed class ApiSpecTests
{
    private static readonly Assembly Lib = typeof(SecretboxKey).Assembly;

    /// <summary>docs/api-spec.md: the class each error category throws in .NET.</summary>
    private static readonly Dictionary<string, Type> Category = new()
    {
        ["argument"] = typeof(ArgumentException),
        ["crypto"] = typeof(DstuException),
        ["state"] = typeof(InvalidOperationException),
    };

    private static JsonElement Load(string name) => JsonDocument.Parse(File.ReadAllText(
        Path.Combine(RepoRoot.Path, "crates", "dstu-core", "tests", "vectors", "api", name))).RootElement;

    private static Type LibType(string name) =>
        Lib.GetType("DstuCore." + name) ?? throw new InvalidOperationException($"no type {name}");

    [Fact]
    public void EveryOperationExistsAndOnlyTheM163OnesAreObsolete()
    {
        foreach (var op in Load("operations.json").GetProperty("operations").EnumerateArray())
        {
            var id = op.GetProperty("id").GetString()!;
            var name = op.GetProperty("names").GetProperty("dotnet").GetString()!;
            var dot = name.IndexOf('.');
            var type = LibType(dot < 0 ? name : name[..dot]);
            var members = dot < 0
                ? type.GetConstructors().Cast<MemberInfo>().ToArray()
                : type.GetMember(name[(dot + 1)..], BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance);
            Assert.True(members.Length > 0, $"{id}: {name}");
            var obsolete = type.IsDefined(typeof(ObsoleteAttribute)) || members.Any(m => m.IsDefined(typeof(ObsoleteAttribute)));
            Assert.True(obsolete == id.StartsWith("sign.", StringComparison.Ordinal), $"{id}: {name}");
        }
    }

    [Fact]
    public void EveryConstantHasTheSpecValue()
    {
        foreach (var c in Load("operations.json").GetProperty("constants").EnumerateArray())
        {
            var name = c.GetProperty("names").GetProperty("dotnet").GetString()!;
            var dot = name.IndexOf('.');
            var field = LibType(name[..dot]).GetField(name[(dot + 1)..], BindingFlags.Public | BindingFlags.Static);
            Assert.NotNull(field);
            Assert.Equal(c.GetProperty("value").GetInt64(), Convert.ToInt64(field!.GetValue(null), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    [Fact]
    public void EveryOldNameStillWorksAndIsObsolete()
    {
        foreach (var a in Load("operations.json").GetProperty("deprecated_aliases").GetProperty("dotnet").EnumerateArray())
        {
            var old = LibType(a.GetProperty("old").GetString()!);
            Assert.True(old.IsDefined(typeof(ObsoleteAttribute)), old.Name);
            Assert.NotNull(LibType(a.GetProperty("new").GetString()!));
        }
    }

    private static byte[] B(object? o) => o switch
    {
        byte[] b => b,
        string s => Encoding.UTF8.GetBytes(s),
        _ => throw new InvalidOperationException($"not bytes: {o}"),
    };

    private delegate object? Op(object? target, object?[] a);

#pragma warning disable CS0618 // the m=163 entries call the obsolete types on purpose
    /// <summary>One entry per operation the behavior cases use; keys cross as their bytes.</summary>
    private static readonly Dictionary<string, Op> Ops = new()
    {
        ["auth.keygen"] = (_, _) => { using var k = AuthKey.Generate(); return k.ToBytes(); },
        ["auth.compute"] = (_, a) => { using var k = AuthKey.FromBytes(B(a[0])); return k.Compute(B(a[1])); },
        ["auth.verify"] = (_, a) => { using var k = AuthKey.FromBytes(B(a[0])); k.Verify(B(a[1]), B(a[2])); return null; },

        ["box.keygen"] = (_, _) => { using var k = BoxSecretKey.Generate(); return k.ToBytes(); },
        ["box.public_key"] = (_, a) => { using var k = BoxSecretKey.FromBytes(B(a[0])); using var p = k.PublicKey(); return p.ToBytes(); },
        ["box.seal"] = (_, a) => { using var p = BoxPublicKey.FromBytes(B(a[0])); return p.Seal(B(a[1])); },
        ["box.open"] = (_, a) => { using var k = BoxSecretKey.FromBytes(B(a[0])); return k.Open(B(a[1])); },
        ["box384.keygen"] = (_, _) => { using var k = Box384SecretKey.Generate(); return k.ToBytes(); },
        ["box384.public_key"] = (_, a) => { using var k = Box384SecretKey.FromBytes(B(a[0])); using var p = k.PublicKey(); return p.ToBytes(); },
        ["box384.seal"] = (_, a) => { using var p = Box384PublicKey.FromBytes(B(a[0])); return p.Seal(B(a[1])); },
        ["box384.open"] = (_, a) => { using var k = Box384SecretKey.FromBytes(B(a[0])); return k.Open(B(a[1])); },
        ["box512.keygen"] = (_, _) => { using var k = Box512SecretKey.Generate(); return k.ToBytes(); },
        ["box512.public_key"] = (_, a) => { using var k = Box512SecretKey.FromBytes(B(a[0])); using var p = k.PublicKey(); return p.ToBytes(); },
        ["box512.seal"] = (_, a) => { using var p = Box512PublicKey.FromBytes(B(a[0])); return p.Seal(B(a[1])); },
        ["box512.open"] = (_, a) => { using var k = Box512SecretKey.FromBytes(B(a[0])); return k.Open(B(a[1])); },

        ["generichash.hash256"] = (_, a) => GenericHash.Hash256(B(a[0])),
        ["generichash.hash384"] = (_, a) => GenericHash.Hash384(B(a[0])),
        ["generichash.hash512"] = (_, a) => GenericHash.Hash512(B(a[0])),
        ["generichash.kupyna256_hasher.new"] = (_, _) => new Kupyna256Hasher(),
        ["generichash.kupyna256_hasher.update"] = (h, a) => { ((Kupyna256Hasher)h!).Update(B(a[0])); return null; },
        ["generichash.kupyna256_hasher.finalize"] = (h, _) => ((Kupyna256Hasher)h!).Finalize(),
        ["generichash.kupyna384_hasher.new"] = (_, _) => new Kupyna384Hasher(),
        ["generichash.kupyna384_hasher.update"] = (h, a) => { ((Kupyna384Hasher)h!).Update(B(a[0])); return null; },
        ["generichash.kupyna384_hasher.finalize"] = (h, _) => ((Kupyna384Hasher)h!).Finalize(),
        ["generichash.kupyna512_hasher.new"] = (_, _) => new Kupyna512Hasher(),
        ["generichash.kupyna512_hasher.update"] = (h, a) => { ((Kupyna512Hasher)h!).Update(B(a[0])); return null; },
        ["generichash.kupyna512_hasher.finalize"] = (h, _) => ((Kupyna512Hasher)h!).Finalize(),

        ["kdf.keygen"] = (_, _) => { using var k = KdfMasterKey.Generate(); return k.ToBytes(); },
        ["kdf.derive_subkey"] = (_, a) => { using var k = KdfMasterKey.FromBytes(B(a[0])); return k.DeriveSubkey((ulong)(long)a[1]!, B(a[2])); },

        ["pwhash.hash_password"] = (_, a) => Pwhash.HashPassword(B(a[0]), (PwhashStrength)(int)(long)a[1]!),
        ["key_line.encode"] = (_, a) => KeyLine.Encode((string)a[0]!, B(a[1])),
        ["key_line.decode"] = (_, a) => KeyLine.Decode((string)a[0]!, B(a[1])),
        ["pwhash.verify_password"] = (_, a) => Pwhash.VerifyPassword(B(a[0]), (string)a[1]!),
        ["pwhash.derive_key"] = (_, a) => Pwhash.DeriveKey(B(a[0]), B(a[1]), (PwhashStrength)(int)(long)a[2]!),

        ["randombytes.buf"] = (_, a) => RandomBytes.Buf((int)(long)a[0]!),

        ["secretbox.keygen"] = (_, _) => { using var k = SecretboxKey.Generate(); return k.ToBytes(); },
        ["secretbox.seal"] = (_, a) => { using var k = SecretboxKey.FromBytes(B(a[0])); return k.Seal(B(a[1])); },
        ["secretbox.open"] = (_, a) => { using var k = SecretboxKey.FromBytes(B(a[0])); return k.Open(B(a[1])); },

        ["secretstream.keygen"] = (_, _) => { using var k = SecretstreamKey.Generate(); return k.ToBytes(); },
        ["secretstream.push_state.new"] = (_, a) => { using var k = SecretstreamKey.FromBytes(B(a[0])); return new SecretStreamPushState(k); },
        ["secretstream.pull_state.new"] = (_, a) => { using var k = SecretstreamKey.FromBytes(B(a[0])); return new SecretStreamPullState(k, B(a[1])); },
        ["secretstream.file_encryptor.new"] = (_, a) => { using var k = SecretstreamKey.FromBytes(B(a[0])); return new SecretStreamFileEncryptor(k); },
        ["secretstream.file_decryptor.new"] = (_, a) => { using var k = SecretstreamKey.FromBytes(B(a[0])); return new SecretStreamFileDecryptor(k); },
        ["secretstream.push_state.header"] = (s, _) => ((SecretStreamPushState)s!).Header,
        ["secretstream.push_state.is_finalized"] = (s, _) => ((SecretStreamPushState)s!).IsFinalized,
        ["secretstream.push_state.push"] = (s, a) => ((SecretStreamPushState)s!).Push((SecretStreamTag)a[0]!, B(a[1])),
        ["secretstream.pull_state.is_finalized"] = (s, _) => ((SecretStreamPullState)s!).IsFinalized,
        ["secretstream.file_encryptor.box_seal"] = (_, a) => { using var p = BoxPublicKey.FromBytes(B(a[0])); return SecretStreamFileEncryptor.BoxSeal(p); },
        ["secretstream.file_decryptor.box_open"] = (_, a) => { using var k = BoxSecretKey.FromBytes(B(a[0])); return SecretStreamFileDecryptor.BoxOpen(k, B(a[1])); },
        ["secretstream.file_encryptor.box384_seal"] = (_, a) => { using var p = Box384PublicKey.FromBytes(B(a[0])); return SecretStreamFileEncryptor.Box384Seal(p); },
        ["secretstream.file_decryptor.box384_open"] = (_, a) => { using var k = Box384SecretKey.FromBytes(B(a[0])); return SecretStreamFileDecryptor.Box384Open(k, B(a[1])); },
        ["secretstream.file_encryptor.box512_seal"] = (_, a) => { using var p = Box512PublicKey.FromBytes(B(a[0])); return SecretStreamFileEncryptor.Box512Seal(p); },
        ["secretstream.file_decryptor.box512_open"] = (_, a) => { using var k = Box512SecretKey.FromBytes(B(a[0])); return SecretStreamFileDecryptor.Box512Open(k, B(a[1])); },
        ["secretstream.pull_state.pull"] = (s, a) => ((SecretStreamPullState)s!).Pull((SecretStreamTag)a[0]!, B(a[1]), B(a[2])),
        ["secretstream.file_encryptor.seal_chunk"] = (e, a) => ((SecretStreamFileEncryptor)e!).SealChunk(B(a[0])),
        ["secretstream.file_encryptor.seal_final"] = (e, a) => ((SecretStreamFileEncryptor)e!).SealFinal(B(a[0])),
        ["secretstream.file_decryptor.feed"] = (d, a) => ((SecretStreamFileDecryptor)d!).Feed(B(a[0])),
        ["secretstream.file_decryptor.finish"] = (d, _) => ((SecretStreamFileDecryptor)d!).Finish(),
        ["secretstream.file_encryptor.passphrase_seal"] = (_, a) => SecretStreamFileEncryptor.PassphraseSeal(B(a[0])),
        ["secretstream.file_decryptor.passphrase_open"] = (_, a) => SecretStreamFileDecryptor.PassphraseOpen(B(a[0]), B(a[1])),

        ["self_test"] = (_, _) => { SelfTest.Run(); return null; },

        ["sign.keygen"] = (_, _) => { using var k = SigningKey.Generate(); return k.ToBytes(); },
        ["sign.verifying_key"] = (_, a) => { using var k = SigningKey.FromBytes(B(a[0])); using var v = k.VerifyingKey(); return v.ToBytes(); },
        ["sign.sign"] = (_, a) => { using var k = SigningKey.FromBytes(B(a[0])); return k.Sign(B(a[1])); },
        ["sign.sign_digest"] = (_, a) => { using var k = SigningKey.FromBytes(B(a[0])); return k.SignDigest(B(a[1])); },
        ["sign.verify"] = (_, a) => { using var v = VerifyingKey.FromBytes(B(a[0])); return v.Verify(B(a[1]), B(a[2])); },
        ["sign.verify_digest"] = (_, a) => { using var v = VerifyingKey.FromBytes(B(a[0])); return v.VerifyDigest(B(a[1]), B(a[2])); },
        ["sign257.keygen"] = (_, _) => { using var k = SigningKey257.Generate(); return k.ToBytes(); },
        ["sign257.verifying_key"] = (_, a) => { using var k = SigningKey257.FromBytes(B(a[0])); using var v = k.VerifyingKey(); return v.ToBytes(); },
        ["sign257.sign"] = (_, a) => { using var k = SigningKey257.FromBytes(B(a[0])); return k.Sign(B(a[1])); },
        ["sign257.sign_digest"] = (_, a) => { using var k = SigningKey257.FromBytes(B(a[0])); return k.SignDigest(B(a[1])); },
        ["sign257.verify"] = (_, a) => { using var v = VerifyingKey257.FromBytes(B(a[0])); return v.Verify(B(a[1]), B(a[2])); },
        ["sign257.verify_digest"] = (_, a) => { using var v = VerifyingKey257.FromBytes(B(a[0])); return v.VerifyDigest(B(a[1]), B(a[2])); },
        ["sign431.keygen"] = (_, _) => { using var k = SigningKey431.Generate(); return k.ToBytes(); },
        ["sign431.verifying_key"] = (_, a) => { using var k = SigningKey431.FromBytes(B(a[0])); using var v = k.VerifyingKey(); return v.ToBytes(); },
        ["sign431.sign"] = (_, a) => { using var k = SigningKey431.FromBytes(B(a[0])); return k.Sign(B(a[1])); },
        ["sign431.sign_digest"] = (_, a) => { using var k = SigningKey431.FromBytes(B(a[0])); return k.SignDigest(B(a[1])); },
        ["sign431.verify"] = (_, a) => { using var v = VerifyingKey431.FromBytes(B(a[0])); return v.Verify(B(a[1]), B(a[2])); },
        ["sign431.verify_digest"] = (_, a) => { using var v = VerifyingKey431.FromBytes(B(a[0])); return v.VerifyDigest(B(a[1]), B(a[2])); },

        ["stream.keygen"] = (_, _) => { using var k = StreamCipherKey.Generate(); return k.ToBytes(); },
        ["stream.encrypt"] = (_, a) => { using var k = StreamCipherKey.FromBytes(B(a[0])); return k.Encrypt(B(a[1])); },
        ["stream.decrypt"] = (_, a) => { using var k = StreamCipherKey.FromBytes(B(a[0])); return k.Decrypt(B(a[1])); },
    };
#pragma warning restore CS0618

    public static TheoryData<string> CaseNames()
    {
        var data = new TheoryData<string>();
        foreach (var c in Load("behavior.json").GetProperty("cases").EnumerateArray())
        {
            data.Add(c.GetProperty("name").GetString()!);
        }

        return data;
    }

    private static object? Arg(JsonElement spec, Dictionary<string, object?> saved)
    {
        var prop = spec.EnumerateObject().First();
        var v = prop.Value;
        switch (prop.Name)
        {
            case "hex":
                return Convert.FromHexString(v.GetString()!);
            case "fill":
                return Enumerable.Repeat((byte)v[0].GetInt32(), v[1].GetInt32()).ToArray();
            case "ref":
                return saved[v.GetString()!];
            case "flip":
                var flipped = (byte[])B(saved[v.GetString()!]).Clone();
                var at = spec.GetProperty("at").GetInt32();
                flipped[at < 0 ? flipped.Length + at : at] ^= 1;
                return flipped;
            case "append":
                return B(saved[v.GetString()!]).Concat(Convert.FromHexString(spec.GetProperty("hex").GetString()!)).ToArray();
            case "int":
                return v.GetInt64();
            case "text":
                return v.GetString();
            case "tag":
                return Enum.Parse<SecretStreamTag>(v.GetString()!, ignoreCase: true);
            case "utf8":
                return Encoding.UTF8.GetBytes(v.GetString()!);
            default:
                throw new InvalidOperationException($"unknown argument kind {prop.Name}");
        }
    }

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void BehavesAsSpecified(string caseName)
    {
        var testCase = Load("behavior.json").GetProperty("cases").EnumerateArray()
            .First(c => c.GetProperty("name").GetString() == caseName);
        var saved = new Dictionary<string, object?>();
        foreach (var step in testCase.GetProperty("steps").EnumerateArray())
        {
            var op = step.GetProperty("op").GetString()!;
            Assert.True(Ops.ContainsKey(op), $"no entry for {op}");
            var args = step.GetProperty("args").EnumerateArray().Select(a => Arg(a, saved)).ToArray();
            var target = step.TryGetProperty("on", out var on) ? saved[on.GetString()!] : null;
            var expect = step.GetProperty("expect").EnumerateObject().First();
            if (expect.Name == "error")
            {
                var e = Record.Exception(() => Ops[op](target, args));
                Assert.NotNull(e);
                Assert.IsAssignableFrom(Category[expect.Value.GetString()!], e);
                // A caught panic or a wrapper bug also surfaces as InvalidOperationException, and
                // a disposed object as its subclass: neither is the state error the spec means.
                Assert.IsNotType<ObjectDisposedException>(e);
                Assert.DoesNotContain("internal error", e!.Message, StringComparison.Ordinal);
                continue;
            }

            var got = Ops[op](target, args);
            switch (expect.Name)
            {
                case "ok":
                    break;
                case "returns":
                    Assert.Equal(expect.Value.GetBoolean(), (bool)got!);
                    break;
                case "equals":
                    Assert.Equal(B(Arg(expect.Value, saved)), B(got));
                    break;
                case "not_equals":
                    Assert.NotEqual(B(Arg(expect.Value, saved)), B(got));
                    break;
                case "length":
                    Assert.Equal(expect.Value.GetInt32(), B(got).Length);
                    break;
                default:
                    throw new InvalidOperationException($"unknown expectation {expect.Name}");
            }

            if (step.TryGetProperty("save", out var save))
            {
                saved[save.GetString()!] = got;
            }
        }

        foreach (var value in saved.Values)
        {
            (value as IDisposable)?.Dispose();
        }
    }
}
