# frozen_string_literal: true

# Four jobs with real files: keep a key in a file, encrypt with a passphrase, encrypt to a public
# key, sign a large file. No file is ever whole in memory, and `uacrypt` can use every file made
# here.
#
# Run: ruby examples/keys_and_files.rb [an empty directory to leave the files in]

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "dstu_core"
require "tmpdir"

BUFFER_BYTES = 64 * 1024

# Never replaces a file that is already there. Only the owner can read the new one; on Windows the
# mode does nothing, and the rights come from the folder.
def create_private(path)
  File.open(path, File::WRONLY | File::CREAT | File::EXCL | File::BINARY, 0o600)
end

def save_key(path, kind, key)
  create_private(path).tap { |f| f.write(DstuCore.key_line_encode(kind, key)) }.close
end

# Refuses a damaged file and a key of another kind.
def load_key(path, kind)
  DstuCore.key_line_decode(kind, File.binread(path))
end

def each_part(path)
  File.open(path, "rb") do |f|
    while (part = f.read(BUFFER_BYTES))
      yield part
    end
  end
end

# A cut or damaged file shows only when its bad chunk is reached, so the plaintext gets its real
# name after the last chunk is checked.
def save_decrypted(decryptor, target)
  part = "#{target}.part"
  out = create_private(part)
  begin
    decryptor.each { |chunk| out.write(chunk) }
    out.close
    File.rename(part, target)
  ensure
    begin
      out.close
    ensure
      FileUtils.rm_f(part)
    end
  end
end

def key_in_a_file(dir, report)
  save_key("#{dir}/symmetric.key", "symmetric", DstuCore.secretstream_keygen)

  key = load_key("#{dir}/symmetric.key", "symmetric")
  File.open("#{dir}/report.enc", "wb") do |out|
    DstuCore::SecretStreamEncryptor.open(key, out) { |enc| each_part(report) { |part| enc.write(part) } }
  end
  puts "saved a key, loaded it and encrypted a file with it"
end

def passphrase(dir, report)
  # Each side runs Argon2id once: about a second and 256 MiB of memory.
  secret = "correct horse battery staple"
  File.open("#{dir}/report.pass", "wb") do |out|
    DstuCore::SecretStreamEncryptor.for_passphrase(secret, out) do |enc|
      each_part(report) { |part| enc.write(part) }
    end
  end

  File.open("#{dir}/report.pass", "rb") do |inp|
    save_decrypted(DstuCore::SecretStreamDecryptor.for_passphrase(secret, inp), "#{dir}/report.from-pass")
  end
  puts "encrypted and decrypted a file with a passphrase"
end

def to_a_public_key(dir, report)
  generated = DstuCore.box384_keygen
  save_key("#{dir}/box-secret.key", "box384-secret", generated)
  save_key("#{dir}/box-public.key", "box384-public", DstuCore.box384_public_key(generated))

  # The sender needs the public key only.
  public_key = load_key("#{dir}/box-public.key", "box384-public")
  File.open("#{dir}/report.box", "wb") do |out|
    DstuCore::SecretStreamEncryptor.for_box384(public_key, out) do |enc|
      each_part(report) { |part| enc.write(part) }
    end
  end

  secret_key = load_key("#{dir}/box-secret.key", "box384-secret")
  File.open("#{dir}/report.box", "rb") do |inp|
    save_decrypted(DstuCore::SecretStreamDecryptor.for_box384(secret_key, inp), "#{dir}/report.from-box")
  end
  puts "encrypted a file to a public key and decrypted it with the secret key"
end

def hash_file(path)
  hasher = DstuCore::Kupyna256Hasher.new
  each_part(path) { |part| hasher.update(part) }
  hasher.finalize
end

def sign_a_large_file(dir, report)
  signing_key = DstuCore.sign257_keygen
  verifying_key = DstuCore.sign257_verifying_key(signing_key)
  save_key("#{dir}/sign-secret.key", "sign257-secret", signing_key)
  save_key("#{dir}/sign-public.key", "sign257-public", verifying_key)

  signature = DstuCore.sign257_digest(signing_key, hash_file(report))
  File.binwrite("#{dir}/report.sig", signature)

  matches = DstuCore.sign257_verify_digest(verifying_key, hash_file(report), signature)
  raise "the signature does not match the file" unless matches

  puts "hashed a file in parts, signed the hash and verified the signature"
end

def run(dir)
  report = "#{dir}/report.bin"
  File.open(report, "wb") do |f|
    20_001.times { |number| f.write(format("line %05d of a report\n", number)) }
  end

  key_in_a_file(dir, report)
  passphrase(dir, report)
  to_a_public_key(dir, report)
  sign_a_large_file(dir, report)
end

if ARGV.empty?
  Dir.mktmpdir { |dir| run(dir) }
else
  run(ARGV.first)
end
