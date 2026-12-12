# frozen_string_literal: true

# crypto_sign431 (DSTU 4145 m=431) - m=431 sibling of crypto_sign (T-338). Correctness
# (round trip, determinism of the nonce derivation), rejection (wrong message/wrong key), misuse
# (invalid signing key - zero/out-of-range, wrong-length verifying key/signature).
RSpec.describe "DstuCore sign431" do
  it "round-trips sign/verify" do
    signing_key = DstuCore.sign431_keygen
    verifying_key = DstuCore.sign431_verifying_key(signing_key)
    message = "a message whose origin and integrity matter"
    signature = DstuCore.sign431_message(signing_key, message)
    expect(DstuCore.sign431_verify(verifying_key, message, signature)).to be(true)
  end

  it "is deterministic" do
    signing_key = DstuCore.sign431_keygen
    message = "same message every time"
    expect(DstuCore.sign431_message(signing_key, message)).to eq(DstuCore.sign431_message(signing_key, message))
  end

  it "rejects the wrong message" do
    signing_key = DstuCore.sign431_keygen
    verifying_key = DstuCore.sign431_verifying_key(signing_key)
    signature = DstuCore.sign431_message(signing_key, "original message")
    expect(DstuCore.sign431_verify(verifying_key, "a different message", signature)).to be(false)
  end

  it "rejects the wrong key" do
    signing_key = DstuCore.sign431_keygen
    other_verifying_key = DstuCore.sign431_verifying_key(DstuCore.sign431_keygen)
    message = "message"
    signature = DstuCore.sign431_message(signing_key, message)
    expect(DstuCore.sign431_verify(other_verifying_key, message, signature)).to be(false)
  end

  it "rejects an all-zero signing key" do
    expect { DstuCore.sign431_verifying_key("\x00" * 54) }.to raise_error(ArgumentError)
  end

  it "rejects a wrong-length signing key" do
    expect { DstuCore.sign431_message("too short", "message") }.to raise_error(ArgumentError)
  end

  it "rejects a wrong-length verifying key" do
    expect { DstuCore.sign431_verify("too short", "message", "\x00" * 108) }.to raise_error(ArgumentError)
  end

  it "rejects a wrong-length signature" do
    signing_key = DstuCore.sign431_keygen
    verifying_key = DstuCore.sign431_verifying_key(signing_key)
    expect { DstuCore.sign431_verify(verifying_key, "message", "too short") }.to raise_error(ArgumentError)
  end
end
