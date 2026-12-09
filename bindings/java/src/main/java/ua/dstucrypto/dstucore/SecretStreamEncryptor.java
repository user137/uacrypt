package ua.dstucrypto.dstucore;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;

import java.io.IOException;
import java.io.OutputStream;

/**
 * Write-only, streaming {@code crypto_secretstream} pipeline (D-118, matching
 * {@code bindings/python/python/dstu_core/secretstream.py}'s own step-3 split) - hides
 * header/tag/framing bookkeeping behind {@link #write}. The framing itself (record layout, the
 * 8 KiB rule, {@code Final}) is dstu-core's stream-file codec (T-284); this class only buffers and
 * writes.
 *
 * <p><strong>Wire format matches {@code uacrypt encrypt}/{@code decrypt} exactly</strong> (D-68,
 * D-208): a version byte and a 32-byte header, followed by one record per chunk,
 * {@code tagByte(1) || chunkLenLE(4) || ciphertext(chunkLen) || authTag(16)}. Every record but the
 * {@code Final} one is exactly 8 KiB; the shared vectors in
 * {@code crates/dstu-core/tests/vectors/secretstream-file/} pin this.
 *
 * <p><strong>The sink follows {@code java.io}'s filter-stream convention</strong> (D-220 O-F,
 * T-275): {@link #complete} writes the {@code Final} record and flushes the sink, {@link #flush}
 * flushes it, and {@link #close} closes it. <strong>{@link #close} never finalizes the
 * stream</strong> - only {@link #complete} does. A {@code try}-with-resources {@code close()}
 * cannot see whether the block exited via exception or normally, so finalizing there would turn
 * a failed write into a complete-looking but truncated stream (D-65, D-118). Call
 * {@link #complete} explicitly on every success path. A caller who must keep the sink open
 * wraps it in a stream whose {@code close()} does nothing.
 */
public final class SecretStreamEncryptor extends OutputStream {
    static {
        NativeLoader.ensureLoaded();
    }

    private static final int CHUNK_BYTES = SecretStream.CHUNK_BYTES;

    private final OutputStream out;
    private final SecretStreamFileEncryptor enc;
    private final byte[] buffer = new byte[CHUNK_BYTES];
    private int buffered = 0;
    private boolean completed = false;
    private boolean closed = false;

    // A streaming encryptor's entire purpose is writing to the caller's sink repeatedly over its
    // lifetime (SpotBugs EI_EXPOSE_REP2, T-208) - the same "store the wrapped stream by reference"
    // shape java.io.FilterOutputStream/DeflaterOutputStream use in the JDK itself. There is no
    // meaningful defensive copy of an OutputStream to make here.
    public SecretStreamEncryptor(byte[] key, OutputStream out) throws IOException {
        this(out, new SecretStreamFileEncryptor(key));
    }

    @SuppressFBWarnings(value = "EI_EXPOSE_REP2", justification = "streaming encryptor must retain the caller's sink to write to it, same as java.io.FilterOutputStream")
    private SecretStreamEncryptor(OutputStream out, SecretStreamFileEncryptor enc) throws IOException {
        this.out = out;
        this.enc = enc;
        try {
            out.write(enc.prefix());
        } catch (IOException | RuntimeException e) {
            enc.close();
            throw e;
        }
    }

    /**
     * {@code crypto_box} sealed to {@code publicKey} as a stream (format v3, T-265/T-269): the
     * same bytes {@link Box#seal} returns, written chunk by chunk.
     */
    public static SecretStreamEncryptor forBox(byte[] publicKey, OutputStream out) throws IOException {
        return new SecretStreamEncryptor(out, SecretStreamFileEncryptor.boxSeal(publicKey));
    }

    /** {@code crypto_box384} counterpart of {@link #forBox}. */
    public static SecretStreamEncryptor forBox384(byte[] publicKey, OutputStream out) throws IOException {
        return new SecretStreamEncryptor(out, SecretStreamFileEncryptor.box384Seal(publicKey));
    }

    /** {@code crypto_box512} counterpart of {@link #forBox}. */
    public static SecretStreamEncryptor forBox512(byte[] publicKey, OutputStream out) throws IOException {
        return new SecretStreamEncryptor(out, SecretStreamFileEncryptor.box512Seal(publicKey));
    }

    /**
     * A passphrase file (D-219/D-240) - the bytes {@code uacrypt encrypt --passphrase} writes.
     * Runs Argon2id (256 MiB, t=3, about a second) on the calling thread before writing anything.
     */
    public static SecretStreamEncryptor forPassphrase(byte[] passphrase, OutputStream out) throws IOException {
        return new SecretStreamEncryptor(out, SecretStreamFileEncryptor.passphraseSeal(passphrase));
    }

    @Override
    public void write(int b) throws IOException {
        write(new byte[] {(byte) b}, 0, 1);
    }

    /**
     * Buffers the bytes, sealing every full 8 KiB chunk that is certain not to be the last one.
     * The trailing partial (or exactly-8-KiB) chunk is held back until {@link #complete}, since
     * only {@code complete()} knows no more data is coming. Full chunks are sealed straight from
     * {@code b} by offset, so one large write costs linear time (T-276).
     */
    @Override
    public void write(byte[] b, int off, int len) throws IOException {
        checkWritable();
        if (off < 0 || len < 0 || len > b.length - off) {
            throw new IndexOutOfBoundsException("off " + off + ", len " + len + ", length " + b.length);
        }
        if (buffered + len <= CHUNK_BYTES) {
            System.arraycopy(b, off, buffer, buffered, len);
            buffered += len;
            return;
        }
        int pos = off;
        int end = off + len;
        if (buffered > 0) {
            int taken = CHUNK_BYTES - buffered;
            System.arraycopy(b, pos, buffer, buffered, taken);
            pos += taken;
            out.write(enc.sealChunk(buffer, 0));
            buffered = 0;
        }
        while (end - pos > CHUNK_BYTES) {
            out.write(enc.sealChunk(b, pos));
            pos += CHUNK_BYTES;
        }
        System.arraycopy(b, pos, buffer, 0, end - pos);
        buffered = end - pos;
    }

    /**
     * Writes the buffered bytes as the stream's {@code Final} record and flushes the sink.
     * Idempotent - safe to call more than once.
     */
    public void complete() throws IOException {
        if (completed) {
            return;
        }
        checkOpen();
        out.write(enc.sealFinal(buffer, buffered));
        buffered = 0;
        completed = true;
        out.flush();
    }

    /** Flushes the sink. Bytes held back for the next record stay buffered. */
    @Override
    public void flush() throws IOException {
        checkOpen();
        out.flush();
    }

    /**
     * Releases the native handle and closes the sink. Does not finalize the stream - see the
     * class doc.
     */
    @Override
    public void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        enc.close();
        out.close();
    }

    private void checkOpen() {
        if (closed) {
            throw new IllegalStateException("SecretStreamEncryptor already closed");
        }
    }

    private void checkWritable() {
        checkOpen();
        if (completed) {
            throw new IllegalStateException("write after complete()");
        }
    }
}
