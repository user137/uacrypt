using System.Reflection;
using System.Runtime.InteropServices;
using DstuCore;
using Xunit;

namespace DstuCore.Tests;

/// <summary>The native library must not come from the current directory or PATH (T-344).</summary>
public sealed class NativeLibraryPathTests
{
    [Fact]
    public void OnlyTheApplicationAndSystemDirectoriesAreSearched()
    {
        var search = typeof(SelfTest).Assembly.GetCustomAttribute<DefaultDllImportSearchPathsAttribute>();
        Assert.NotNull(search);
        Assert.Equal(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories, search.Paths);
    }
}
