# frozen_string_literal: true

require_relative "lib/harness/version"

Gem::Specification.new do |spec|
  spec.name = "cli-harness"
  spec.version = Harness::VERSION
  spec.authors = ["Jonathan Siegel"]
  spec.email = ["<248302+usiegj00@users.noreply.github.com>"]

  spec.summary = "Drive coding-agent CLIs (Claude Code, Codex, Cursor, Grok, Antigravity, Oh My Pi) from Ruby"
  spec.description = "Builds each CLI's sign-in, probe and headless run commands, and reads its screens, errors and plan limits."
  spec.homepage = "https://github.com/aluminumio/cli-harness"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage

  spec.files = Dir.chdir(__dir__) do
    `git ls-files -z`.split("\x0").reject do |f|
      (File.expand_path(f) == __FILE__) || f.start_with?(*%w[bin/ test/ spec/ features/ .git .github Gemfile])
    end
  end
  spec.require_paths = ["lib"]

  spec.add_development_dependency "rspec", "~> 3.12"
end
