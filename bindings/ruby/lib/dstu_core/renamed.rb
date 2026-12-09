# frozen_string_literal: true

# DSTU cryptographic primitives (native extension); this file keeps the names from before the
# shared API spec (T-335/D-276) working for one release.
module DstuCore
  # Each old method still works and warns in Ruby's :deprecated category (silent unless
  # Warning[:deprecated] is on), pointing at the caller.
  module RenamedMethods
    { kupyna256: :generichash_hash256, kupyna512: :generichash_hash512 }.each do |old, new|
      define_method(old) do |*args|
        warn("DstuCore.#{old} is deprecated; use DstuCore.#{new}", category: :deprecated, uplevel: 1)
        public_send(new, *args)
      end
    end
  end

  extend RenamedMethods

  PWHASH_SALTBYTES = PWHASH_SALT_BYTES
  deprecate_constant :PWHASH_SALTBYTES
end
