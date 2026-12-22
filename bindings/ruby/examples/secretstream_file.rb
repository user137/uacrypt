# frozen_string_literal: true

# crypto_secretstream: encrypt/decrypt a file incrementally, chunk by chunk, via the idiomatic
# SecretStreamEncryptor/SecretStreamDecryptor wrapper (docs/DECISIONS.md D-118). The wire format matches
# `uacrypt encrypt`/`decrypt` exactly - a file this writes is decryptable by the `uacrypt` CLI and
# vice versa. Neither the plaintext nor the encrypted file is ever whole in memory.
#
# Run: ruby examples/secretstream_file.rb

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "dstu_core"
require "tmpdir"

key = DstuCore.secretstream_keygen

Dir.mktmpdir do |tmp|
  plain_path = File.join(tmp, "message.txt")
  encrypted_path = File.join(tmp, "message.enc")
  decrypted_path = File.join(tmp, "message.dec")
  File.open(plain_path, "wb") do |f|
    1000.times { f.write("a message spread across more than one 8 KiB chunk\n") }
  end

  File.open(plain_path, "rb") do |inp|
    File.open(encrypted_path, "wb") do |out|
      DstuCore::SecretStreamEncryptor.open(key, out) do |enc|
        while (part = inp.read(64 * 1024))
          enc.write(part)
        end
      end
    end
  end

  # A cut or damaged file shows only when its bad chunk is reached: use the plaintext only after
  # the loop ends without an exception.
  File.open(encrypted_path, "rb") do |inp|
    File.open(decrypted_path, "wb") do |out|
      DstuCore::SecretStreamDecryptor.open(key, inp) { |dec| dec.each { |chunk| out.write(chunk) } }
    end
  end

  raise "round trip failed" unless FileUtils.compare_file(plain_path, decrypted_path)

  puts "#{File.size(plain_path)} bytes -> #{File.size(encrypted_path)} bytes on disk, round-tripped OK"
end
