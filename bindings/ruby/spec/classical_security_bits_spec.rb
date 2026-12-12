# frozen_string_literal: true

require "json"

# T-334(a): each curve-based module's classical security level equals the shared vector
# (crates/dstu-core/tests/vectors/classical_security_bits.json), and the m=163 sign_* methods emit a
# deprecation warning (Ruby's :deprecated category, shown only when enabled) while the m=257/box
# ones never do. Mirrors bindings/python/tests/test_classical_security_bits.py.
RSpec.describe "DstuCore classical security bits" do
  vector = JSON.parse(
    File.read(
      File.expand_path("../../../crates/dstu-core/tests/vectors/classical_security_bits.json", __dir__),
      encoding: "UTF-8"
    )
  )

  around do |example|
    previous = Warning[:deprecated]
    Warning[:deprecated] = true
    example.run
  ensure
    Warning[:deprecated] = previous
  end

  it "matches the shared vector under the exact constant names" do
    expect(DstuCore::SIGN_CLASSICAL_SECURITY_BITS).to eq(vector["sign"])
    expect(DstuCore::SIGN257_CLASSICAL_SECURITY_BITS).to eq(vector["sign257"])
    expect(DstuCore::SIGN431_CLASSICAL_SECURITY_BITS).to eq(vector["sign431"])
    expect(DstuCore::BOX_CLASSICAL_SECURITY_BITS).to eq(vector["box"])
    expect(DstuCore::BOX384_CLASSICAL_SECURITY_BITS).to eq(vector["box384"])
    expect(DstuCore::BOX512_CLASSICAL_SECURITY_BITS).to eq(vector["box512"])
  end

  it "lets an application enforce a minimum" do
    expect(DstuCore::SIGN_CLASSICAL_SECURITY_BITS).to be < 128
    expect(DstuCore::SIGN257_CLASSICAL_SECURITY_BITS).to be >= 128
    expect(DstuCore::SIGN431_CLASSICAL_SECURITY_BITS).to be >= 192
  end

  it "warns on every m=163 call and still works" do
    signing_key = nil
    verifying_key = nil
    signature = nil
    expect { signing_key = DstuCore.sign_keygen }.to output(/m=163.*sign257/).to_stderr
    expect { verifying_key = DstuCore.sign_verifying_key(signing_key) }.to output(/m=163/).to_stderr
    expect { signature = DstuCore.sign_message(signing_key, "legacy") }.to output(/m=163/).to_stderr
    expect { expect(DstuCore.sign_verify(verifying_key, "legacy", signature)).to be(true) }
      .to output(/m=163/).to_stderr
  end

  it "stays silent when deprecation warnings are off" do
    Warning[:deprecated] = false
    expect { DstuCore.sign_keygen }.not_to output.to_stderr
  end

  it "keeps the native error for a rejected m=163 key" do
    expect { DstuCore.sign_verifying_key("\x00".b * 21) }.to raise_error(ArgumentError)
      .and output(/m=163/).to_stderr
  end

  it "never warns an m=257 or box user" do
    expect do
      signing_key = DstuCore.sign257_keygen
      signature = DstuCore.sign257_message(signing_key, "current")
      DstuCore.sign257_verify(DstuCore.sign257_verifying_key(signing_key), "current", signature)
      secret = DstuCore.box_keygen
      DstuCore.box_open(secret, DstuCore.box_seal(DstuCore.box_public_key(secret), "current"))
    end.not_to output.to_stderr
  end
end
