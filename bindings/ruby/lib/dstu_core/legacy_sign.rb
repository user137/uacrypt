# frozen_string_literal: true

# DSTU cryptographic primitives (native extension); this file adds the m=163 deprecation.
module DstuCore
  # T-334(a): the m=163 sign_* methods warn in Ruby's :deprecated category (silent unless
  # Warning[:deprecated] is on, e.g. `ruby -W:deprecated`), pointing at the caller. The native
  # methods are unchanged; this module is prepended to DstuCore's singleton class.
  module LegacySignDeprecation
    MESSAGE = "DSTU 4145 m=163 gives about 80-bit security and is deprecated; " \
              "use the sign257_* methods for new keys (see docs/SECURITY.md)"

    %i[sign_keygen sign_verifying_key sign_message sign_verify sign_digest sign_verify_digest].each do |name|
      define_method(name) do |*args|
        warn(MESSAGE, category: :deprecated, uplevel: 1)
        super(*args)
      end
    end
  end

  singleton_class.prepend(LegacySignDeprecation)
end
