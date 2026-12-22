using DstuCore;
using Xunit;

namespace DstuCore.Tests;

/// <summary>The shared cases (ApiSpecTests) cover the rest; a NUL is this binding's own trap, because the
/// C side stops reading the kind there.</summary>
public class KeyLineTests
{
    [Fact]
    public void AKindWithNulIsRefused()
    {
        Assert.Throws<ArgumentException>(() => KeyLine.Encode("symmetric\0x", new byte[32]));
        Assert.Throws<ArgumentException>(() => KeyLine.Decode("symmetric\0", []));
    }
}
