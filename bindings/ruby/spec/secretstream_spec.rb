# frozen_string_literal: true

require "json"
require "stringio"
require "tempfile"

# crypto_secretstream - both the low-level SecretStreamPushState/PullState (step 2) and the
# idiomatic SecretStreamEncryptor/SecretStreamDecryptor pipeline (step 3, D-118). Three categories per
# D-64/D-65: correctness (round trip across chunk-boundary sizes, plus real byte-for-byte interop
# with `uacrypt encrypt`/`decrypt`'s own wire format), rejection (tamper, oversized chunk, trailing
# data), misuse (wrong-length key, write-after-close).
RSpec.describe "DstuCore secretstream" do
  repo_root = File.expand_path("../../..", __dir__)
  uacrypt_candidates = [
    File.join(repo_root, "target", "release", "uacrypt.exe"),
    File.join(repo_root, "target", "debug", "uacrypt.exe"),
    File.join(repo_root, "target", "release", "uacrypt"),
    File.join(repo_root, "target", "debug", "uacrypt")
  ]
  uacrypt = uacrypt_candidates.find { |path| File.file?(path) }

  [0, 1, 100, 8 * 1024, (8 * 1024) + 1, 8 * 1024 * 3, (8 * 1024 * 3) + 777].each do |size|
    it "round-trips a #{size}-byte message across chunk boundaries" do
      key = DstuCore.secretstream_keygen
      plaintext = Random.bytes(size)

      out = StringIO.new
      DstuCore::SecretStreamEncryptor.open(key, out) do |w|
        step = 777
        (0...plaintext.bytesize).step(step) { |i| w.write(plaintext.byteslice(i, step)) }
      end

      out.rewind
      result = DstuCore::SecretStreamDecryptor.open(key, out, &:read_all)
      expect(result).to eq(plaintext)
    end
  end

  it "interoperates with the real uacrypt CLI in both directions", if: uacrypt do
    key = DstuCore.secretstream_keygen
    plaintext = Random.bytes((8 * 1024 * 2) + 555)

    Tempfile.create("key") do |key_file|
      key_file.binmode
      key_file.write(key)
      key_file.close
      # uacrypt reads typed key files (D-212): convert the raw key once.
      typed_key = "#{key_file.path}.txt"
      system(uacrypt, "key-import", "--kind", "symmetric", "--in", key_file.path,
             "--out", typed_key, exception: true)

      Tempfile.create("plain") do |plain_file|
        plain_file.binmode
        plain_file.write(plaintext)
        plain_file.close

        Tempfile.create("rb_encrypted") do |rb_encrypted|
          rb_encrypted.close
          File.open(rb_encrypted.path, "wb") do |f|
            DstuCore::SecretStreamEncryptor.open(key, f) { |w| w.write(plaintext) }
          end

          # Tempfile.create makes the file, and uacrypt refuses an existing --out without --force.
          Tempfile.create("uacrypt_decrypted") do |uacrypt_decrypted|
            uacrypt_decrypted.close
            system(uacrypt, "decrypt", "--key", typed_key, "--in", rb_encrypted.path,
                   "--out", uacrypt_decrypted.path, "--force", exception: true)
            expect(File.binread(uacrypt_decrypted.path)).to eq(plaintext)
          end
        end

        Tempfile.create("uacrypt_encrypted") do |uacrypt_encrypted|
          uacrypt_encrypted.close
          system(uacrypt, "encrypt", "--key", typed_key, "--in", plain_file.path,
                 "--out", uacrypt_encrypted.path, "--force", exception: true)
          File.open(uacrypt_encrypted.path, "rb") do |f|
            result = DstuCore::SecretStreamDecryptor.open(key, f, &:read_all)
            expect(result).to eq(plaintext)
          end
        end
      end
    ensure
      File.delete(typed_key) if typed_key && File.exist?(typed_key)
    end
  end

  # `skip` (rather than silently omitting the example) keeps this visible in RSpec's own summary
  # line ("N pending") rather than a quietly smaller example count - `cargo xtask ruby`/CI always
  # build `uacrypt --release` from the repo root before this suite runs (step 5), so in the
  # pipeline that actually matters this never skips; a bare local `bundle exec rspec` without that
  # build step is the only case where it does, and RSpec's own output makes that visible.
  it "documents the uacrypt-missing case explicitly", if: uacrypt.nil? do
    raise "CI must build uacrypt first" if ENV["CI"]

    skip "uacrypt binary not built (cargo build -p uacrypt --release)"
  end

  it "rejects a tampered chunk" do
    key = DstuCore.secretstream_keygen
    out = StringIO.new
    DstuCore::SecretStreamEncryptor.open(key, out) { |w| w.write("secret message") }
    data = out.string.dup
    data[-1] = (data[-1].ord ^ 1).chr
    expect do
      DstuCore::SecretStreamDecryptor.open(key, StringIO.new(data), &:read_all)
    end.to raise_error(DstuCore::Error)
  end

  it "rejects a truncated stream" do
    key = DstuCore.secretstream_keygen
    out = StringIO.new
    DstuCore::SecretStreamEncryptor.open(key, out) { |w| w.write("x" * 20_000) }
    truncated = out.string[0, 100]
    expect do
      DstuCore::SecretStreamDecryptor.open(key, StringIO.new(truncated), &:read_all)
    end.to raise_error(DstuCore::Error)
  end

  it "still fails when read again after a truncation error" do
    key = DstuCore.secretstream_keygen
    out = StringIO.new
    DstuCore::SecretStreamEncryptor.open(key, out) { |w| w.write("x" * 20_000) }
    dec = DstuCore::SecretStreamDecryptor.new(key, StringIO.new(out.string[0, 100]))
    expect { dec.read_all }.to raise_error(DstuCore::Error)
    expect { dec.read_all }.to raise_error(StandardError) { |e| expect(e).not_to be_a(NoMethodError) }
  end

  # T-224: the values a signed 32-bit reader would see as negative are refused too.
  [8193, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF].each do |declared|
    it "rejects an oversized declared chunk length of #{declared}" do
      key = DstuCore.secretstream_keygen
      push = DstuCore::SecretStreamPushState.new(key)
      malicious = [2].pack("C") + push.header + [DstuCore::SECRETSTREAM_TAG_FINAL].pack("C") + [declared].pack("V")
      expect do
        DstuCore::SecretStreamDecryptor.open(key, StringIO.new(malicious), &:read_all)
      end.to raise_error(DstuCore::Error, /too large/)
    end
  end

  it "rejects trailing data after Final" do
    key = DstuCore.secretstream_keygen
    out = StringIO.new
    DstuCore::SecretStreamEncryptor.open(key, out) { |w| w.write("msg") }
    data = "#{out.string}unexpected trailing bytes"
    expect do
      DstuCore::SecretStreamDecryptor.open(key, StringIO.new(data), &:read_all)
    end.to raise_error(DstuCore::Error, /trailing/)
  end

  it "leaves the stream unfinalized when the block raises mid-write" do
    key = DstuCore.secretstream_keygen
    out = StringIO.new
    expect do
      DstuCore::SecretStreamEncryptor.open(key, out) do |w|
        w.write("chunk one")
        raise "simulated failure mid-stream"
      end
    end.to raise_error(RuntimeError, "simulated failure mid-stream")

    out.rewind
    expect do
      DstuCore::SecretStreamDecryptor.open(key, out, &:read_all)
    end.to raise_error(DstuCore::Error)
  end

  # D-208: the same files every reader (uacrypt and all 8 bindings) is tested against.
  shared = JSON.parse(
    File.read(File.join(repo_root, "crates", "dstu-core", "tests", "vectors", "secretstream-file", "v2.json"))
  )
  expected_message = {
    "unsupported_version" => /unsupported stream format version/,
    "bad_chunk_length" => /non-final chunk/,
    "truncated" => /truncated/,
    "auth" => /authentication failed/,
    "trailing_data" => /trailing data/,
    "oversized_chunk" => /chunk too large/,
    "unknown_tag" => /unrecognized chunk tag/
  }
  shared["cases"].each do |c|
    it "handles the shared stream-file vector #{c['name']}" do
      key = [shared["key_hex"]].pack("H*")
      file = StringIO.new([c["file_hex"]].pack("H*"))
      if c["expect"] == "ok"
        plaintext = DstuCore::SecretStreamDecryptor.open(key, file, &:read_all)
        expect(plaintext).to eq([c["plaintext_hex"]].pack("H*"))
      else
        expect do
          DstuCore::SecretStreamDecryptor.open(key, file, &:read_all)
        end.to raise_error(DstuCore::Error, expected_message.fetch(c["expect"]))
      end
    end
  end

  it "writes the format version first" do
    out = StringIO.new
    DstuCore::SecretStreamEncryptor.open(DstuCore.secretstream_keygen, out) { |w| w.write("x") }
    expect(out.string.getbyte(0)).to eq(2)
  end

  it "rejects a truncated 8-byte auth tag (T-238)" do
    key = DstuCore.secretstream_keygen
    push = DstuCore::SecretStreamPushState.new(key)
    ciphertext, auth_tag = push.push(DstuCore::SECRETSTREAM_TAG_FINAL, "secret")
    pull = DstuCore::SecretStreamPullState.new(key, push.header)
    expect do
      pull.pull(DstuCore::SECRETSTREAM_TAG_FINAL, ciphertext, auth_tag.byteslice(0, 8))
    end.to raise_error(ArgumentError, /length/) # a wrong-length argument, like a key (T-335)
    expect(pull.finalized?).to be(false)
  end

  it "rejects a wrong-length key" do
    expect { DstuCore::SecretStreamPushState.new("too short") }.to raise_error(ArgumentError)
  end

  it "raises the sink's own error from new, write and close" do
    sink = Struct.new(:left) do
      def write(data)
        raise Errno::ENOSPC if left.zero?

        self.left -= 1
        data.bytesize
      end
    end
    key = DstuCore.secretstream_keygen
    expect { DstuCore::SecretStreamEncryptor.new(key, sink.new(0)) }.to raise_error(Errno::ENOSPC)
    writer = DstuCore::SecretStreamEncryptor.new(key, sink.new(1))
    expect { writer.write("x" * 20_000) }.to raise_error(Errno::ENOSPC)
    writer = DstuCore::SecretStreamEncryptor.new(key, sink.new(1))
    writer.write("short")
    expect { writer.close }.to raise_error(Errno::ENOSPC)
  end

  it "refuses a tag that is not a whole number in range as an argument error" do
    push = DstuCore::SecretStreamPushState.new(DstuCore.secretstream_keygen)
    [256, -1, 0.5, 2**70, nil].each do |tag|
      expect { push.push(tag, "x") }.to raise_error(ArgumentError, /tag/), tag.inspect
      expect { DstuCore.pwhash_derive_key("pw", "s" * 16, tag) }.to raise_error(ArgumentError, /strength/), tag.inspect
    end
  end

  it "rejects write after close" do
    key = DstuCore.secretstream_keygen
    out = StringIO.new
    writer = DstuCore::SecretStreamEncryptor.new(key, out)
    writer.write("data")
    writer.close
    expect { writer.write("more data") }.to raise_error(ArgumentError, "closed stream")
  end

  it "gives the same plaintext for one large write and many small writes (T-276 shape)" do
    key = DstuCore.secretstream_keygen
    message = Random.new(1).bytes((3 * DstuCore::SECRETSTREAM_CHUNK_BYTES) + 1234)
    big = StringIO.new
    DstuCore::SecretStreamEncryptor.open(key, big) { |w| w.write(message) }
    small = StringIO.new
    DstuCore::SecretStreamEncryptor.open(key, small) do |w|
      (0...message.bytesize).step(1000) { |i| w.write(message.byteslice(i, 1000)) }
    end
    [big, small].each do |io|
      io.rewind
      expect(DstuCore::SecretStreamDecryptor.open(key, io, &:read_all)).to eq(message)
    end
  end

  it "never yields the Final chunk of a stream with trailing data (T-284)" do
    key = DstuCore.secretstream_keygen
    full = "A" * DstuCore::SECRETSTREAM_CHUNK_BYTES
    out = StringIO.new
    DstuCore::SecretStreamEncryptor.open(key, out) { |w| w.write("#{full}last") }
    seen = []
    reader = DstuCore::SecretStreamDecryptor.new(key, StringIO.new("#{out.string}x"))
    expect { reader.each { |chunk| seen << chunk } }.to raise_error(DstuCore::Error, /trailing data/)
    expect(seen).to eq([full.b])
  end
end
