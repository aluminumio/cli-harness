# cli-harness

Drive coding-agent CLIs from Ruby: Claude Code (`claude`), Codex (`codex`), Cursor (`cursor`), Grok (`grok`),
Antigravity (`agy`) and Oh My Pi (`omp`). The gem runs nothing itself. It builds the commands and environment
for a sign-in, a probe and a headless run, and it reads what the CLI prints: sign-in links and codes, errors,
expired logins, rate limits and plan limits. It needs only the Ruby standard library.

## Installation

The gem is not on rubygems.org. Add it to your Gemfile from GitHub:

```ruby
gem "cli-harness", github: "aluminumio/cli-harness", tag: "v0.1.0", require: "harness"
```

## Interface

- `Harness.names`: the CLIs, `%w[claude codex cursor grok agy omp]`.
- `Harness[name, home:, platform: RUBY_PLATFORM]`: the adapter for one CLI, with its config in `home`.
  `Harness["omp", home:, provider: Harness::Omp::Provider.new(...)]` adds an OpenAI-compatible provider.
- `Harness.utf8(text)`: the text as UTF-8 with terminal escapes removed.

An adapter has:

- `name`, `label`, `install`, `version_command`, `logins`, `key_login?(method)`, `pastes_code?`.
- `env`, `key_env(method)`, `secret_env(secret, method:)`, `settings(method)`, `credential_files`.
  Give a secret to the CLI through stdin (`secret_env`), never on its command line.
- `login(method)`: a `Harness::Launch` (`argv`, `env`, `shell`) for the sign-in.
  `read(Harness::Screen.new(text:, exit_status:))` gives a `Harness::Sign` (`url`, `code`, `input`, `done`, `failure`).
- `headless(prompt, model:)`: the argv of a one-prompt run.
- `probe_launch` and `probe(output, exit_status, secrets:)`: a `Harness::Probe` (`ok`, `error`, `expired`,
  `rate_limited`, `until`).
- `readings`, `limits?(method)`, `limits(outputs, files:)`: a `Harness::Limits` (`windows`, `email`, `org`, `plan`).
- `models(output)`: the models the login serves, for a CLI that lists them.
- `redact(text, *secrets)`: the text with the secrets and token-shaped words hidden.

## Example

```ruby
require "harness"

codex = Harness["codex", home: "/tmp/codex-home"]
launch = codex.probe_launch
output, status = Open3.capture2e(launch.env, *launch.argv, stdin_data: "")
probe = codex.probe(output, status.exitstatus)
probe.ok           # => false
probe.expired      # => true when the CLI says the login has expired
probe.rate_limited # => true when the CLI says a limit was hit
```

## Development

```bash
bundle install
bundle exec rspec
```

The screens in `spec/fixtures/cli` were captured from each CLI at its adapter's version, with codes, keys,
emails and ids replaced by made-up values of the same shape.

## License

MIT. See `LICENSE.txt`.
