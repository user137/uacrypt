# frozen_string_literal: true

require "open3"
require "rbconfig"
require "tmpdir"

# Every script in examples/ runs, and the files keys_and_files.rb makes work in the real uacrypt
# (T-349).
RSpec.describe "examples" do
  examples = File.expand_path("../examples", __dir__)
  target = File.expand_path("../../../target", __dir__)
  uacrypt = %w[release debug].product(%w[uacrypt.exe uacrypt])
                             .map { |parts| File.join(target, *parts) }.find { |path| File.file?(path) }

  run_example = lambda do |name, *args|
    output, status = Open3.capture2e(RbConfig.ruby, File.join(examples, name), *args)
    [status.success?, output]
  end

  Dir.children(examples).grep(/\.rb\z/).sort.each do |name|
    it "runs #{name}" do
      ok, output = run_example.call(name)
      expect(ok).to be(true), output
    end
  end

  it "makes files the real uacrypt accepts", if: uacrypt || ENV.fetch("CI", nil) do
    expect(uacrypt).not_to be_nil, "CI must build uacrypt first"
    Dir.mktmpdir do |dir|
      ok, output = run_example.call("keys_and_files.rb", dir)
      expect(ok).to be(true), output

      File.binwrite("#{dir}/pw.txt", "correct horse battery staple\n")
      ["decrypt --key symmetric.key --in report.enc --out report.1",
       "decrypt --passphrase-file pw.txt --in report.pass --out report.2",
       "box-open --key box-secret.key --in report.box --out report.3",
       "verify --key sign-public.key --in report.bin --sig report.sig"].each do |line|
        system(uacrypt, *line.split, chdir: dir, exception: true)
      end

      report = File.binread("#{dir}/report.bin")
      %w[report.1 report.2 report.3 report.from-pass report.from-box].each do |name|
        expect(File.binread("#{dir}/#{name}") == report).to be(true), name
      end
      expect(Dir.glob("#{dir}/*.part")).to be_empty
      %w[symmetric.key report.from-pass].each do |name|
        expect(File.stat("#{dir}/#{name}").mode & 0o777).to eq(0o600), name unless Gem.win_platform?
      end
    end
  end

  %w[symmetric.key report.from-pass.part].each do |name|
    it "never replaces #{name}" do
      Dir.mktmpdir do |dir|
        File.binwrite("#{dir}/#{name}", "already here")
        ok, = run_example.call("keys_and_files.rb", dir)
        expect(ok).to be(false)
        expect(File.binread("#{dir}/#{name}")).to eq("already here")
      end
    end
  end
end
