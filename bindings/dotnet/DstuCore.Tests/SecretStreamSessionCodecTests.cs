using DstuCore;
using Xunit;

namespace DstuCore.Tests;

/// <summary>Happy paths of the chunk session and the stream-file codec, public since T-335; the
/// failure categories are the shared behavior cases (<see cref="ApiSpecTests"/>).</summary>
public class SecretStreamSessionCodecTests
{
    [Fact]
    public void PushedChunksPullBackWithTheirTags()
    {
        using var key = SecretstreamKey.Generate();
        using var push = new SecretStreamPushState(key);
        var (ct1, tag1) = push.Push(SecretStreamTag.Message, "first"u8.ToArray());
        var (ct2, tag2) = push.Push(SecretStreamTag.Final, "second"u8.ToArray());
        Assert.True(push.IsFinalized);

        using var pull = new SecretStreamPullState(key, push.Header);
        var (pt1, t1) = pull.Pull(SecretStreamTag.Message, ct1, tag1);
        Assert.False(pull.IsFinalized);
        var (pt2, t2) = pull.Pull(SecretStreamTag.Final, ct2, tag2);
        Assert.Equal("first"u8.ToArray(), pt1);
        Assert.Equal(SecretStreamTag.Message, t1);
        Assert.Equal("second"u8.ToArray(), pt2);
        Assert.Equal(SecretStreamTag.Final, t2);
        Assert.True(pull.IsFinalized);
    }

    [Fact]
    public void TheCodecWritesTheStreamFileFormat()
    {
        var message = new byte[DstuConstants.SecretstreamChunkBytes + 100];
        new Random(7).NextBytes(message);
        using var key = SecretstreamKey.Generate();
        using var enc = new SecretStreamFileEncryptor(key);
        var file = new MemoryStream();
        file.Write(enc.Prefix);
        file.Write(enc.SealChunk(message.AsSpan(0, DstuConstants.SecretstreamChunkBytes)));
        file.Write(enc.SealFinal(message.AsSpan(DstuConstants.SecretstreamChunkBytes)));
        var bytes = file.ToArray();

        using var dec = new SecretStreamFileDecryptor(key);
        var plaintext = new List<byte>();
        var pos = 0;
        while (dec.NextLen > 0 && pos + dec.NextLen <= bytes.Length)
        {
            var take = dec.NextLen;
            plaintext.AddRange(dec.Feed(bytes[pos..(pos + take)]));
            pos += take;
        }

        plaintext.AddRange(dec.Finish());
        Assert.Equal(message, plaintext.ToArray());

        // The stream class reads what the public codec wrote: the codec is the real file format.
        using var reader = new SecretStreamDecryptStream(new MemoryStream(bytes), key);
        using var decrypted = new MemoryStream();
        reader.CopyTo(decrypted);
        Assert.Equal(message, decrypted.ToArray());
    }

    [Fact]
    public void FeedAfterFinishIsAStateError()
    {
        using var key = SecretstreamKey.Generate();
        using var enc = new SecretStreamFileEncryptor(key);
        var bytes = enc.Prefix.Concat(enc.SealFinal("x"u8)).ToArray();
        using var dec = new SecretStreamFileDecryptor(key);
        var pos = 0;
        while (dec.NextLen > 0 && pos + dec.NextLen <= bytes.Length)
        {
            var take = dec.NextLen;
            dec.Feed(bytes[pos..(pos + take)]);
            pos += take;
        }

        Assert.Equal("x"u8.ToArray(), dec.Finish());
        Assert.Throws<InvalidOperationException>(() => dec.Feed(new byte[1]));
    }
}
