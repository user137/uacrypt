using System.Reflection;
using System.Runtime.InteropServices;
using Xunit;

namespace DstuCore.Tests;

/// <summary>
/// CWE-416: a key, hasher or stream state used after <c>Dispose</c> is refused, never handed to
/// the native library. The types are found by reflection, so a new one is covered from its first day.
/// </summary>
public class DisposedHandleTests
{
    private static object Create(Type type)
    {
        const BindingFlags flags = BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly;
        if (type.GetMethod("Generate", flags, Type.EmptyTypes) is { } generate)
        {
            return generate.Invoke(null, null)!;
        }

        // A public key comes from the secret key of the same algorithm.
        foreach (var secret in Handles().Where(t => t.GetMethod("Generate", flags, Type.EmptyTypes) is not null))
        {
            if (secret.GetMethods().FirstOrDefault(m => m.ReturnType == type && m.GetParameters().Length == 0) is { } derive)
            {
                return derive.Invoke(Create(secret), null)!;
            }
        }

        return Activator.CreateInstance(type)!;
    }

    private static IEnumerable<Type> Handles() =>
        typeof(AuthKey).Assembly.GetExportedTypes().Where(t =>
            t.GetFields(BindingFlags.NonPublic | BindingFlags.Instance).Any(f => f.FieldType.IsSubclassOf(typeof(SafeHandle)))
            && (t.GetMethod("Generate", Type.EmptyTypes) is not null || t.Name.Contains("Key") || t.Name.Contains("Hasher")));

    // Digests and signatures of every curve, so some pair passes each method's length checks.
    private static readonly int[] Lengths = { 0, 32, 42, 48, 66, 108 };

    private static IEnumerable<int[]> LengthPairs => Lengths.SelectMany(a => Lengths.Select(b => new[] { a, b }));

    public static IEnumerable<object[]> HandleTypes() => Handles().Select(t => new object[] { t });

    [Theory]
    [MemberData(nameof(HandleTypes))]
    public void EveryMethodOfADisposedHandleIsRefused(Type type)
    {
        var handle = Create(type);
        ((IDisposable)handle).Dispose();
        var checkedMethods = 0;
        foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly))
        {
            if (method.Name == "Dispose" || method.IsSpecialName || method.GetParameters().Any(p => p.ParameterType != typeof(byte[])))
            {
                continue;
            }

            var refused = false;
            foreach (var lengths in LengthPairs)
            {
                var arguments = method.GetParameters().Select((_, i) => (object)new byte[lengths[i]]).ToArray();
                var error = Assert.Throws<TargetInvocationException>(() => method.Invoke(handle, arguments)).InnerException;
                if (error is ObjectDisposedException)
                {
                    refused = true;
                    break;
                }

                // Anything else must be the method's own length check: another pair passes it.
                Assert.True(error is ArgumentException or DstuException, $"{method.Name}: {error}");
            }

            Assert.True(refused, $"{type.Name}.{method.Name} never refused the disposed handle");
            checkedMethods++;
        }

        Assert.True(checkedMethods > 0, $"no method of {type.Name} was checked");
    }

    [Fact]
    public void TheReflectionFindsTheHandles() => Assert.True(Handles().Count() >= 18, string.Join(", ", Handles().Select(t => t.Name)));
}
