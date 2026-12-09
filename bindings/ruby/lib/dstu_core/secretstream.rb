# frozen_string_literal: true

# `crypto_secretstream` idiomatic wrapper (docs/DECISIONS.md D-118, docs/bindings-strategy.md
# T-160 step 3) - hides chunk/tag/header bookkeeping behind `write`/`each`. The framing itself
# (record layout, length rules, Final, trailing data) is dstu-core's stream-file codec, exposed as
# SecretStreamFileEncryptor/SecretStreamFileDecryptor (T-284); this file does only I/O. Modeled on
# stdlib's own
# Zlib::GzipWriter/Zlib::GzipReader - the same "wraps an IO, transforms chunks transparently"
# shape, the closest Ruby-native precedent for this problem (matching Python's file-like object,
# Node's stream.Transform).
#
# **Wire format matches `uacrypt encrypt`/`decrypt` exactly**
# (crates/uacrypt/src/lib.rs's `run_secretstream_encrypt`/`run_secretstream_decrypt`, D-68):
# `version (1) || header (32 bytes)` followed by one record per chunk, `tag_byte (1) ||
# chunk_len_u32_le (4) || ciphertext (chunk_len) || auth_tag (16)`. Every record but the Final one is
# exactly 8 KiB (`SECRETSTREAM_CHUNK_BYTES`, part of the format since D-208, not an independent
# choice) - a file `SecretStreamEncryptor` writes is decryptable by `uacrypt decrypt` and vice versa.
# The shared vectors in crates/dstu-core/tests/vectors/secretstream-file/ pin this.
#
# **Every `String` this wrapper touches is binary (`ASCII-8BIT`/`BINARY`)**, both what it writes
# to `out`/`inp` and what `#read_all`/`#each` yield - matching every underlying `crypto_*` wrapper
# function (`RString::to_bytes`, D-134). A caller passing UTF-8 text must `.b`/
# `force_encoding("BINARY")` before comparing against the decrypted result, or the comparison sees
# differing encodings and fails even when the bytes match (`"привіт".b == "привіт"` is `false` in
# Ruby) - this is a caller-side encoding-compare gotcha, not a bug in this wrapper.
module DstuCore
  # The codec enforces the wire constants (D-208); SECRETSTREAM_CHUNK_BYTES and the other sizes are
  # the native extension's, from the core (T-335).
  # Matches dstu-core's crypto_secretstream::FORMAT_VERSION (D-208); the shared vectors pin it.
  SECRETSTREAM_FORMAT_VERSION = 2

  # Write-only wrapper: buffers input and pushes each full 8 KiB chunk to `out` as it fills, hiding
  # the header/tag/framing bookkeeping entirely.
  #
  #   File.open("out.bin", "wb") do |f|
  #     DstuCore::SecretStreamEncryptor.open(key, f) { |w| w.write("a whole file, incrementally") }
  #   end
  class SecretStreamEncryptor
    def initialize(key, out)
      start(SecretStreamFileEncryptor.new(key), out)
    end

    # Block form: yields a writer, then closes it - **only on the success path**. The D-118
    # pitfall this deliberately avoids: Ruby's own "always runs, even on error" cleanup idiom
    # (`ensure`, the shape `File.open`/`Zlib::GzipWriter.wrap` both use) would finalize (emit the
    # `Final` chunk) even when the block raised partway through, producing a stream that looks
    # complete but silently drops data - violates D-65's "no partial output treated as valid on
    # failure." If a truncated-but-decryptable prefix is genuinely wanted, call `close` explicitly
    # inside a `rescue` clause instead.
    def self.open(key, out, &) = started(new(key, out), &)

    # T-335: a stream sealed to a crypto_box public key, or a passphrase file. With a block, the
    # same success-path-only close as `open`; without one, the writer itself.
    def self.for_box(public_key, out, &) = started(BoxEncryptor.new(public_key, out), &)
    def self.for_box384(public_key, out, &) = started(Box384Encryptor.new(public_key, out), &)
    def self.for_box512(public_key, out, &) = started(Box512Encryptor.new(public_key, out), &)
    def self.for_passphrase(passphrase, out, &) = started(PassphraseEncryptor.new(passphrase, out), &)

    def self.started(writer)
      return writer unless block_given?

      yield writer
      writer.close
      writer
    end
    private_class_method :started

    def closed?
      @closed
    end

    # Buffers `data`, sealing every full 8 KiB chunk that is certain not to be the last one. The
    # trailing partial (or exactly-8-KiB) chunk is held back until `close`, since only `close`
    # knows no more data is coming - an exact multiple of 8 KiB must end in a full Final record
    # (D-208). Full chunks are cut from `data` by offset, so one large write costs linear time
    # (T-276).
    def write(data)
      raise IOError, "closed stream" if @closed

      data = data.b
      pos = top_up_buffer(data)
      while data.bytesize - pos > SECRETSTREAM_CHUNK_BYTES
        @out.write(@enc.seal_chunk(data.byteslice(pos, SECRETSTREAM_CHUNK_BYTES)))
        pos += SECRETSTREAM_CHUNK_BYTES
      end
      @buf << data.byteslice(pos..)
      data.bytesize
    end

    alias << write

    # Flushes any buffered bytes as the stream's Final chunk. Idempotent - safe to call more than
    # once, matching normal Ruby `IO#close` semantics.
    def close
      return if @closed

      @out.write(@enc.seal_final(@buf))
      @buf = +""
      @closed = true
    end

    private

    def start(enc, out)
      @out = out
      @out.binmode if @out.respond_to?(:binmode)
      @enc = enc
      @buf = +""
      @closed = false
      @out.write(@enc.prefix)
    end

    # Adds `data` to the held-back chunk if it all fits; otherwise tops that chunk up to a full one
    # and seals it, since more data follows. Returns how many bytes of `data` it consumed.
    def top_up_buffer(data)
      return 0 if @buf.empty?

      if @buf.bytesize + data.bytesize <= SECRETSTREAM_CHUNK_BYTES
        @buf << data
        return data.bytesize
      end
      taken = SECRETSTREAM_CHUNK_BYTES - @buf.bytesize
      @buf << data.byteslice(0, taken)
      @out.write(@enc.seal_chunk(@buf))
      @buf = +""
      taken
    end
  end

  # Read-only, chunk-iterating wrapper: reads and decrypts one chunk from `inp` at a time.
  # `include Enumerable` gives `to_a`/`map`/etc. for free; `read_all` joins every plaintext chunk
  # into one `String`, bounded only by available memory (the same caveat `crypto_secretbox`
  # already carries). Raises `DstuCore::Error` on authentication failure or truncation - a
  # dropped/tampered/reordered chunk, or a stream that ends before a Final chunk, both fail closed
  # rather than yielding wrong plaintext.
  #
  #   File.open("out.bin", "rb") do |f|
  #     plaintext = DstuCore::SecretStreamDecryptor.open(key, f, &:read_all)
  #   end
  class SecretStreamDecryptor
    include Enumerable

    def initialize(key, inp)
      bind(inp)
      start(SecretStreamFileDecryptor.new(key))
    end

    def self.open(key, inp, &) = started(new(key, inp), &)

    # T-335: reads a stream sealed to a crypto_box key, or a passphrase file. With a block, yields
    # the reader and returns the block's value, as `open` does; without one, the reader itself.
    def self.for_box(secret_key, inp, &) = started(BoxDecryptor.new(secret_key, inp), &)
    def self.for_box384(secret_key, inp, &) = started(Box384Decryptor.new(secret_key, inp), &)
    def self.for_box512(secret_key, inp, &) = started(Box512Decryptor.new(secret_key, inp), &)
    def self.for_passphrase(passphrase, inp, &) = started(PassphraseDecryptor.new(passphrase, inp), &)

    def self.started(reader)
      block_given? ? yield(reader) : reader
    end
    private_class_method :started

    def each
      return enum_for(:each) unless block_given?

      until @done
        plaintext = step
        yield plaintext unless plaintext.empty?
      end
    end

    def read_all
      each.to_a.join
    end

    # No-op - present for symmetry with SecretStreamEncryptor and Ruby's own IO-like `close` idiom.
    def close; end

    private

    def bind(inp)
      @inp = inp
      @inp.binmode if @inp.respond_to?(:binmode)
    end

    def start(dec)
      @dec = dec
      @done = false
      # The version byte and header, read now so a wrong version fails at construction.
      2.times { step }
    end

    # The bytes in front of the stream file (a box prefix, a passphrase-file header); a shorter
    # input cannot be opened at all.
    def read_prefix(size, what)
      prefix = read_up_to(size)
      raise Error, "input too short to contain a #{what}" if prefix.bytesize < size

      prefix
    end

    # Feeds the codec one `next_len` read: the plaintext that read released (possibly empty), or
    # at end of input the Final chunk's (after which the stream is done).
    def step
      want = @dec.next_len
      data = read_up_to(want)
      if data.bytesize < want
        last = @dec.finish
        @done = true
        return last
      end
      @dec.feed(data)
    end

    # Reads until `size` bytes arrived or `inp` ended; a short result means end of input.
    def read_up_to(size)
      pieces = []
      remaining = size
      while remaining.positive?
        piece = @inp.read(remaining)
        break unless piece

        pieces << piece
        remaining -= piece.bytesize
      end
      pieces.join.b
    end
  end

  # crypto_box sealed to `public_key` as a stream (format v3, T-265/T-269): the same bytes
  # `box_seal` returns, written chunk by chunk; `box_open`/BoxDecryptor read them.
  class BoxEncryptor < SecretStreamEncryptor
    def initialize(public_key, out) # rubocop:disable Lint/MissingSuper
      start(SecretStreamFileEncryptor.box_seal(public_key), out)
    end
  end

  # Reads a crypto_box stream (or a `box_seal` blob) with bounded memory.
  class BoxDecryptor < SecretStreamDecryptor
    def initialize(secret_key, inp) # rubocop:disable Lint/MissingSuper
      bind(inp)
      start(SecretStreamFileDecryptor.box_open(secret_key, read_prefix(BOX_OPEN_STREAM_PREFIX_BYTES, "sealed message")))
    end
  end

  # crypto_box384 counterpart of BoxEncryptor.
  class Box384Encryptor < SecretStreamEncryptor
    def initialize(public_key, out) # rubocop:disable Lint/MissingSuper
      start(SecretStreamFileEncryptor.box384_seal(public_key), out)
    end
  end

  # crypto_box384 counterpart of BoxDecryptor.
  class Box384Decryptor < SecretStreamDecryptor
    def initialize(secret_key, inp) # rubocop:disable Lint/MissingSuper
      bind(inp)
      start(SecretStreamFileDecryptor.box384_open(secret_key, read_prefix(BOX384_OPEN_STREAM_PREFIX_BYTES, "sealed message")))
    end
  end

  # crypto_box512 counterpart of BoxEncryptor.
  class Box512Encryptor < SecretStreamEncryptor
    def initialize(public_key, out) # rubocop:disable Lint/MissingSuper
      start(SecretStreamFileEncryptor.box512_seal(public_key), out)
    end
  end

  # crypto_box512 counterpart of BoxDecryptor.
  class Box512Decryptor < SecretStreamDecryptor
    def initialize(secret_key, inp) # rubocop:disable Lint/MissingSuper
      bind(inp)
      start(SecretStreamFileDecryptor.box512_open(secret_key, read_prefix(BOX512_OPEN_STREAM_PREFIX_BYTES, "sealed message")))
    end
  end

  # A passphrase file (D-219/D-240) - the bytes `uacrypt encrypt --passphrase` writes. `new` runs
  # Argon2id (256 MiB, t=3, about a second) before writing anything.
  class PassphraseEncryptor < SecretStreamEncryptor
    def initialize(passphrase, out) # rubocop:disable Lint/MissingSuper
      start(SecretStreamFileEncryptor.passphrase_seal(passphrase), out)
    end
  end

  # Reads a passphrase file. The header is checked before Argon2 runs; a wrong passphrase raises
  # DstuCore::Error at the first record.
  class PassphraseDecryptor < SecretStreamDecryptor
    def initialize(passphrase, inp) # rubocop:disable Lint/MissingSuper
      bind(inp)
      header = read_prefix(PASSPHRASE_FILE_HEADER_BYTES, "passphrase file header")
      start(SecretStreamFileDecryptor.passphrase_open(header, passphrase))
    end
  end

  # The per-source classes behind the factories (T-335).
  private_constant :BoxEncryptor, :BoxDecryptor, :Box384Encryptor, :Box384Decryptor,
                   :Box512Encryptor, :Box512Decryptor, :PassphraseEncryptor, :PassphraseDecryptor

  # T-335/D-276: the names from before the shared API spec; each still works and warns in the
  # :deprecated category, for one release.
  SecretStreamWriter = SecretStreamEncryptor
  SecretStreamReader = SecretStreamDecryptor
  BoxWriter = BoxEncryptor
  BoxReader = BoxDecryptor
  Box384Writer = Box384Encryptor
  Box384Reader = Box384Decryptor
  Box512Writer = Box512Encryptor
  Box512Reader = Box512Decryptor
  PassphraseWriter = PassphraseEncryptor
  PassphraseReader = PassphraseDecryptor
  SECRETSTREAM_AUTH_TAG_BYTES = SECRETSTREAM_TAG_BYTES
  deprecate_constant :SecretStreamWriter, :SecretStreamReader, :BoxWriter, :BoxReader,
                     :Box384Writer, :Box384Reader, :Box512Writer, :Box512Reader,
                     :PassphraseWriter, :PassphraseReader, :SECRETSTREAM_AUTH_TAG_BYTES
end
