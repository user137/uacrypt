# frozen_string_literal: true

require "json"

# T-335/D-276: this binding against the shared API spec (crates/dstu-core/tests/vectors/api/):
# every operation and constant exists under its spec name, every old name still works but warns
# (Ruby's :deprecated category), and every behavior case gives the spec's outcome and error
# category (docs/api-spec.md). Mirrors bindings/python/tests/test_api_spec.py.
RSpec.describe "DstuCore API spec" do
  spec_dir = File.expand_path("../../../crates/dstu-core/tests/vectors/api", __dir__)
  ops = JSON.parse(File.read(File.join(spec_dir, "operations.json"), encoding: "UTF-8"))
  cases = JSON.parse(File.read(File.join(spec_dir, "behavior.json"), encoding: "UTF-8"))["cases"]
  names = ops["operations"].to_h { |op| [op["id"], op["names"]["ruby"]] }

  # docs/api-spec.md: the class each error category raises in Ruby.
  category = { "argument" => ArgumentError, "crypto" => DstuCore::Error, "state" => ArgumentError }

  # "A.b" names a singleton method of DstuCore::A, or an instance method of it; "b" one of DstuCore.
  resolve = lambda do |name|
    *path, method = name.split(".")
    owner = path.reduce(DstuCore) { |mod, part| mod.const_get(part, false) }
    if owner.respond_to?(method) then owner.method(method)
    elsif owner.is_a?(Class) && owner.method_defined?(method) then owner.instance_method(method)
    else raise NameError, "#{name} is not defined"
    end
  end

  it "has every operation" do
    names.each_value { |name| expect { resolve.call(name) }.not_to raise_error, name }
  end

  it "has every constant with the spec value" do
    ops["constants"].each do |c|
      expect(DstuCore.const_get(c["names"]["ruby"], false)).to eq(c["value"]), c["id"]
    end
  end

  context "with deprecation warnings on" do
    around do |example|
      previous = Warning[:deprecated]
      Warning[:deprecated] = true
      example.run
    ensure
      Warning[:deprecated] = previous
    end

    ops["deprecated_aliases"]["ruby"].each do |a|
      it "still resolves #{a['old']} and warns" do
        old = a["old"]
        use = if old.match?(/\A[A-Z]/) then -> { DstuCore.const_get(old) }
              else -> { DstuCore.public_send(old, "") }
              end
        expect { use.call }.to output(/deprecated/).to_stderr
      end
    end
  end

  arg = lambda do |spec, saved|
    kind, value = spec.first
    case kind
    when "hex" then [value].pack("H*")
    when "fill" then value[0].chr.b * value[1]
    when "ref" then saved.fetch(value)
    when "flip"
      b = saved.fetch(value).dup
      b.setbyte(spec["at"], b.getbyte(spec["at"]) ^ 1)
      b
    when "append" then saved.fetch(value) + [spec["hex"]].pack("H*")
    when "int", "text" then value
    when "tag" then DstuCore.const_get("SECRETSTREAM_TAG_#{value.upcase}")
    when "utf8" then value.b
    else raise "unknown argument kind #{kind}"
    end
  end

  cases.each do |c|
    it "behaves as specified: #{c['name']}" do
      saved = {}
      c["steps"].each do |step|
        name = names.fetch(step["op"])
        args = step["args"].map { |a| arg.call(a, saved) }
        call = if step["on"] then -> { saved.fetch(step["on"]).public_send(name.split(".").last, *args) }
               else -> { resolve.call(name).call(*args) }
               end
        kind, want = step["expect"].first
        if kind == "error"
          # Ruby raises ArgumentError for a wrong argument count too; that is the runner's call
          # not matching the binding, never the binding's own argument error.
          expect { call.call }.to raise_error(category.fetch(want)) { |e|
            expect(e.message).not_to match(/wrong number of arguments/), step["op"]
          }
          next
        end
        got = call.call
        case kind
        when "returns" then expect(got).to be(want)
        when "equals" then expect(got).to eq(arg.call(want, saved))
        when "not_equals" then expect(got).not_to eq(arg.call(want, saved))
        when "length" then expect(got.bytesize).to eq(want)
        else expect(kind).to eq("ok"), "unknown expectation #{kind}"
        end
        saved[step["save"]] = got if step["save"]
      end
    end
  end
end
