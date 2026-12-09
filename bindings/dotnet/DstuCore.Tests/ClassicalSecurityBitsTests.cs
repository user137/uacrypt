using System.Reflection;
using System.Text;
using System.Text.Json;
using DstuCore;
using Xunit;

namespace DstuCore.Tests;

/// <summary>T-334(a): each curve-based module's classical security level equals the shared vector
/// (<c>crates/dstu-core/tests/vectors/classical_security_bits.json</c>), and only the m=163
/// <see cref="SigningKey"/>/<see cref="VerifyingKey"/> types are <c>[Obsolete]</c>. Mirrors
/// <c>bindings/python/tests/test_classical_security_bits.py</c>.</summary>
public sealed class ClassicalSecurityBitsTests
{
    private static int Expected(string key)
    {
        var path = Path.Combine(RepoRoot.Path, "crates", "dstu-core", "tests", "vectors", "classical_security_bits.json");
        return JsonDocument.Parse(File.ReadAllText(path)).RootElement.GetProperty(key).GetInt32();
    }

    [Fact]
    public void ConstantsMatchTheSharedVector()
    {
        Assert.Equal(DstuConstants.SignClassicalSecurityBits, Expected("sign"));
        Assert.Equal(DstuConstants.Sign257ClassicalSecurityBits, Expected("sign257"));
        Assert.Equal(DstuConstants.BoxClassicalSecurityBits, Expected("box"));
        Assert.Equal(DstuConstants.Box384ClassicalSecurityBits, Expected("box384"));
        Assert.Equal(DstuConstants.Box512ClassicalSecurityBits, Expected("box512"));
    }

    [Fact]
    public void AnApplicationCanEnforceAMinimum()
    {
        Assert.True(DstuConstants.SignClassicalSecurityBits < 128);
        Assert.True(DstuConstants.Sign257ClassicalSecurityBits >= 128);
    }

#pragma warning disable CS0618 // inspects and calls the obsolete m=163 types on purpose
    [Fact]
    public void OnlyTheM163TypesAreObsolete()
    {
        Assert.NotNull(typeof(SigningKey).GetCustomAttribute<ObsoleteAttribute>());
        Assert.NotNull(typeof(VerifyingKey).GetCustomAttribute<ObsoleteAttribute>());
        foreach (var current in new[] { typeof(SigningKey257), typeof(VerifyingKey257), typeof(BoxSecretKey), typeof(BoxPublicKey), typeof(Box384SecretKey), typeof(Box512SecretKey) })
        {
            Assert.Null(current.GetCustomAttribute<ObsoleteAttribute>());
        }
    }

    [Fact]
    public void TheObsoleteTypesStillWork()
    {
        using var signingKey = SigningKey.Generate();
        using var verifyingKey = signingKey.VerifyingKey();
        var message = Encoding.ASCII.GetBytes("legacy");
        Assert.True(verifyingKey.Verify(message, signingKey.Sign(message)));
    }
#pragma warning restore CS0618
}
