# frozen_string_literal: true

require "rails_helper"
require 'json'
require 'tmpdir'

# Screens and messages in spec/fixtures/cli were captured from each CLI at its
# adapter's VERSION on a Linux host with no sign-in. Codes, challenges, states
# and keys are replaced with made-up values of the same shape.
RSpec.describe Harness do
  def fixture(name)
    File.read(File.join(__dir__, '..', 'fixtures', 'cli', name), encoding: 'UTF-8')
  end

  def screen(text, exit_status = nil)
    Harness::Screen.new(text: text, exit_status: exit_status)
  end

  def adapter(name, **) = described_class[name, home: '/tmp/acct', **]

  it 'scrubs tmux bytes to UTF-8 and drops terminal escapes before parsing' do
    raw = (+"\e[33m\xE2\x9A\xA0 Warning\e[0m caf\xC3").force_encoding(Encoding::US_ASCII)
    expect(described_class.utf8(raw)).to eq('⚠ Warning caf�')
  end

  it 'has one adapter per CLI and refuses others' do
    expect(described_class.names).to eq(%w[claude codex cursor grok agy omp])
    expect(described_class.names.map { |n| adapter(n).label })
      .to eq([ 'Claude Code', 'Codex', 'Cursor', 'Grok', 'Antigravity', 'Oh My Pi' ])
    expect(described_class.names.select { |n| adapter(n).pastes_code? }).to eq(%w[claude agy])
    expect { adapter('vim') }.to raise_error(Harness::Error, /unknown CLI/)
  end

  it 'never shows a screen, a token or a key when inspected' do
    sign = Harness::Sign.new(secret: 'sk-ant-oat01-SECRET')
    expect(sign.inspect).not_to include('SECRET')
    expect(screen('sk-ant-oat01-SECRET').inspect).not_to include('SECRET')
  end

  it 'builds one shell word string from argv and public env' do
    launch = Harness::Launch.new(argv: [ 'codex', 'exec', "it's" ],
                                          env: { 'CODEX_HOME' => '/tmp/a b' })
    expect(Shellwords.split(launch.shell)).to eq([ 'env', 'CODEX_HOME=/tmp/a b', 'codex', 'exec',
                                                  "it's" ])
  end

  describe 'claude (setup-token, moved from Enable ClaudeCli)' do
    let(:claude) { adapter('claude') }
    let(:url) do
      'https://claude.com/cai/oauth/authorize?code=true&' \
        'client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e&response_type=code&' \
        'redirect_uri=https%3A%2F%2Fplatform.claude.com%2Foauth%2Fcode%2Fcallback&' \
        'scope=user%3Ainference&' \
        'code_challenge=OXSG&code_challenge_method=S256&state=T6r3'
    end
    let(:token) { "sk-ant-oat01-#{'a1_B-' * 20}AA" }

    # What `claude setup-token` 2.1.282 shows in a 500-column tmux pane (capture-pane -p -J).
    # The sign-in screen and the refused code were captured on a Linux host; the success
    # screen is the CLI's own text (from its bundled source), since no real sign-in was run.
    let(:sign_in_screen) do
      <<~PANE
        Welcome to Claude Code v2.1.282

         This will guide you through long-lived (1-year) auth token setup for your Claude account. Claude subscription required.

         Browser didn't open? Use the url below to sign in (c to copy)

        #{url}


         Paste code here if prompted >
      PANE
    end
    let(:refused_screen) do
      <<~PANE
        Welcome to Claude Code v2.1.282
         This will guide you through long-lived (1-year) auth token setup for your Claude account. Claude subscription required.
         OAuth error: Request failed with status code 400
         Press Enter to retry.
      PANE
    end
    let(:token_screen) do
      <<~PANE
        Welcome to Claude Code v2.1.282
         ✓ Long-lived authentication token created successfully!

         Your OAuth token (valid for 1 year):

         #{token}

         Store this token securely. You won't be able to see it again.

         Use this token by setting: export CLAUDE_CODE_OAUTH_TOKEN=<token>
      PANE
    end

    it 'is pinned to the CLI whose screens are above: a new version needs new screens' do
      expect(claude.version).to eq('2.1.282')
      expect(claude.installed?('2.1.282 (Claude Code)')).to be(true)
      expect(claude.installed?('2.1.300 (Claude Code)')).to be(false)
      expect(claude.login.argv).to eq(%w[claude setup-token])
    end

    it 'shows the sign-in link once the CLI waits for the code' do
      expect(claude.read(screen(sign_in_screen))).to have_attributes(url: url, input: true,
                                                                     failure: nil)
      expect(claude.read(screen(sign_in_screen.sub(Harness::Claude::PROMPT,
                                                   ''))).url).to be_nil
    end

    # The TUI breaks the link at the pane edge itself, so capture-pane -J cannot join it:
    # `claude setup-token` 2.1.283 in an 80-column pane.
    it 'reads the whole link when the CLI wraps it' do
      wrapped = sign_in_screen.sub(url, url.scan(/.{1,80}/).join("\n"))
      expect(wrapped).to include("44d9-88\ned-5944")
      expect(claude.read(screen(wrapped)).url).to eq(url)
    end

    it 'reads the printed token' do
      expect(claude.read(screen(token_screen))).to have_attributes(secret: token, done: true,
                                                                   failure: nil)
    end

    # The same for the token: in an 80-column pane its last 36 characters go to the next line,
    # which the TUI may or may not indent. The text after the blank line is not part of it.
    it 'reads the whole token when the CLI wraps it, and hides all of it' do
      [ '', ' ' ].each do |indent|
        wrapped = token_screen.sub(" #{token}", " #{token}".scan(/.{1,80}/).join("\n#{indent}"))
        expect(wrapped).to include("\n#{indent}#{token[79..]}\n\n Store")
        sign = claude.read(screen(wrapped))
        expect(sign).to have_attributes(secret: token, done: true, failure: nil)
        expect(sign.lines.join("\n")).not_to include(token[79..])
      end
    end

    it 'does not take a token it could only half read' do
      half = claude.read(screen(token_screen.sub(token, 'sk-ant-oat01-abc…')))
      expect(half.secret).to be_nil
      expect(half.failure).to include('could not be read')
    end

    it 'says why the sign-in stopped' do
      expect(claude.read(screen(refused_screen)).failure).to eq(
        'The sign-in was refused (OAuth error: Request failed with status code 400). ' \
        'Start again for a new link.'
      )
      expect(claude.read(screen("Welcome to Claude Code v2.1.282\n",
                                143)).failure).to include('exited with status 143')
    end

    it 'hides tokens and the pasted code in the lines it shows' do
      pasted = " Paste code here if prompted > abc#def\n\n sk-ant-oat01-SECRET\n#{refused_screen}"
      lines = claude.read(screen(pasted)).lines
      expect(lines.join).not_to include('SECRET', 'abc#def')
      expect(lines).to include(' Paste code here if prompted > [code hidden]', ' [token hidden]',
                               ' OAuth error: Request failed with status code 400')
    end

    it 'puts a setup-token and an API key in their own variables' do
      expect(claude.secret_env('sk-ant-oat01-x', method: :device))
        .to eq('CLAUDE_CODE_OAUTH_TOKEN' => 'sk-ant-oat01-x')
      expect(claude.secret_env('sk-ant-api03-x')).to eq('ANTHROPIC_API_KEY' => 'sk-ant-api03-x')
      expect(claude.env).to eq('CLAUDE_CONFIG_DIR' => '/tmp/acct')
    end

    it 'reads a probe from the one JSON object the CLI prints' do
      ok = claude.probe(
        { is_error: false, result: 'ok', modelUsage: { 'claude-x' => {} } }.to_json, 0
      )
      expect(ok).to have_attributes(ok: true, usage: { 'claude-x' => {} })
      expired = claude.probe({ is_error: true, result: 'OAuth token has expired' }.to_json, 1)
      expect(expired).to have_attributes(ok: false, expired: true, error: 'OAuth token has expired')
      expect(claude.probe('Killed', 137).error).to eq('Killed')
      expect(claude.probe('', 137).error).to eq('The CLI did not return a result: ')
    end
  end

  describe 'codex' do
    let(:codex) { adapter('codex') }

    it 'reads the device link and the one-time code' do
      sign = codex.read(screen(fixture('codex_device.txt')))
      expect(sign).to have_attributes(url: 'https://auth.openai.com/codex/device',
                                      code: 'WXYZ-12345',
                                      input: false, done: false, failure: nil)
    end

    it 'is done when the CLI exits 0 and failed when it exits otherwise' do
      expect(codex.read(screen(fixture('codex_device.txt'), 0)).done).to be(true)
      expect(codex.read(screen(fixture('codex_device.txt'), 1)).failure).to include('status 1')
    end

    it 'keeps its login in CODEX_HOME and takes a key from CODEX_API_KEY' do
      expect(codex.env).to eq('CODEX_HOME' => '/tmp/acct')
      expect(codex.credential_files).to eq([ 'auth.json' ])
      expect(codex.secret_env('sk-proj-x')).to eq('CODEX_API_KEY' => 'sk-proj-x')
      expect(codex.logins).to eq(%i[device api_key])
    end

    it 'runs headless with the coders.yml flags and JSON events' do
      expect(codex.headless('hi', model: 'gpt-5.6-sol')).to eq(
        %w[codex exec --skip-git-repo-check --dangerously-bypass-approvals-and-sandbox --json -m
           gpt-5.6-sol hi]
      )
    end

    it 'reads a refused key from the failed turn and hides the key the CLI echoes' do
      probe = codex.probe(fixture('codex_bad_key.jsonl'), 1, secrets: [ 'sk-proj-fixture0000' ])
      expect(probe).to have_attributes(ok: false, expired: true, rate_limited: false)
      expect(probe.error).to include('Incorrect API key provided: [hidden]')
      expect(probe.error).not_to include('fixture0000')
    end

    it 'calls a run with no login expired' do
      expect(codex.probe(fixture('codex_no_login.txt'), 1)).to have_attributes(expired: true)
    end

    it 'is ok when a turn completed' do
      out = "{\"type\":\"turn.started\"}\n{\"type\":\"turn.completed\",\"usage\":{}}\n"
      expect(codex.probe(out, 0).ok).to be(true)
    end

    # The words come from strings in the 0.157.0 binary ("usage limit", "Try again at ").
    it 'sees a usage limit and when it resets' do
      out = { type: 'turn.failed',
              error: { message: "You've hit your usage limit. Try again at 3:05 PM." } }.to_json
      probe = codex.probe(out, 1)
      expect(probe).to have_attributes(rate_limited: true, expired: false)
      expect(probe.until&.strftime('%H:%M')).to eq('15:05')
    end

    # Antigravity states its weekly quota's reset as a span: "Resets in 96h47m57s."
    it 'takes a reset stated as a span from now' do
      quota = 'Individual quota reached. Please upgrade your subscription to increase your limits.'
      out = { status: 'ERROR', response: '', error: "#{quota} Resets in 96h47m57s." }.to_json
      probe = adapter('agy').probe(out, 1)
      expect(probe).to have_attributes(rate_limited: true, expired: false)
      expect(probe.until).to be_within(60).of(Time.now + (96 * 3600) + (47 * 60) + 57)
      expect(codex.probe(
        { type: 'turn.failed', error: { message: 'Usage limit. Try again in 2h 5m.' } }.to_json, 1
      ).until)
        .to be_within(60).of(Time.now + 7500)
    end

    it 'takes a reset clock time that has gone by today as tomorrow' do
      past = (Time.now - 3600).strftime('%-l:%M %p')
      out = { type: 'turn.failed',
              error: { message: "Usage limit. Try again at #{past}." } }.to_json
      expect(codex.probe(out, 1).until).to be_within(60).of(Time.now + (23 * 3600))
    end

    it 'installs its pinned release' do
      expect(codex.install).to include('rust-v0.157.0/codex-x86_64-unknown-linux-musl.tar.gz')
      expect(codex.installed?('codex-cli 0.157.0')).to be(true)
    end
  end

  describe 'cursor' do
    it 'reads the browser link; there is no code to paste' do
      sign = adapter('cursor').read(screen(fixture('cursor_login.txt')))
      expect(sign.url).to start_with('https://cursor.com/loginDeepControl?challenge=')
      expect(sign.url).to end_with('supportsSelectedTeamLogin=true')
      expect(sign).to have_attributes(input: false, code: nil)
      expect(adapter('cursor').login.env).to include('NO_OPEN_BROWSER' => '1')
    end

    it 'keeps its login in a file on Linux, and in a file on macOS only when told to' do
      linux = adapter('cursor', platform: 'x86_64-linux')
      expect([ linux.env,
              linux.credential_files ]).to eq([ { 'XDG_CONFIG_HOME' => '/tmp/acct' },
                                              [ 'cursor/auth.json' ] ])
      mac = adapter('cursor', platform: 'arm64-darwin24')
      expect(mac.env).to eq('HOME' => '/tmp/acct', 'AGENT_CLI_CREDENTIAL_STORE' => 'file')
      expect(mac.credential_files).to eq([ '.cursor/auth.json' ])
    end

    it 'calls no login and a refused key expired' do
      cursor = adapter('cursor')
      expect(cursor.probe(fixture('cursor_no_login.txt'), 1)).to have_attributes(expired: true)
      expect(cursor.probe(fixture('cursor_bad_key.txt'), 1)).to have_attributes(expired: true)
      expect(cursor.probe(fixture('cursor_bad_key.txt'), 1).error).not_to include("\e[")
      expect(cursor.probe({ type: 'result', is_error: false, result: 'ok' }.to_json,
                          0).ok).to be(true)
    end

    it 'runs headless with the flags that do not block' do
      expect(adapter('cursor').headless('hi')).to eq(%w[cursor-agent -p --output-format json
                                                        --force --trust hi])
    end
  end

  describe 'grok' do
    let(:grok) { adapter('grok') }

    it 'reads the device link and its code' do
      sign = grok.read(screen(fixture('grok_device.txt')))
      expect(sign).to have_attributes(url: 'https://accounts.x.ai/oauth2/device?user_code=WXYZ-2345',
                                      code: 'WXYZ-2345', input: false)
    end

    # The joint Cursor build asks for a sign-in method first; Enable picks Grok and reads the
    # cursor.com link it then shows (seen on the host, 2026-12-07).
    it 'answers the sign-in method menu with Grok, then reads the cursor.com link' do
      expect(grok.read(screen(fixture('grok_unified_menu.txt'))).reply).to eq('Down')
      expect(grok.read(screen(fixture('grok_unified_menu_grok.txt'))).reply).to eq('Enter')
      sign = grok.read(screen(fixture('grok_unified_link.txt')))
      expect(sign.reply).to be_nil
      expect(sign.url).to start_with('https://cursor.com/api/auth/login?redirect_uri=')
      expect(sign.url).to end_with('&force_login=true')
      expect(grok.read(screen(fixture('grok_device.txt'))).reply).to be_nil
    end

    it 'offers only the device login: the key login is not confirmed' do
      expect(grok.logins).to eq([ :device ])
      expect(grok.env).to include('GROK_HOME' => '/tmp/acct', 'XDG_CONFIG_HOME' => '/tmp/acct')
    end

    # An update of its own while a run starts leaves `grok --version` silent, and the
    # host's install then races it.
    it 'turns off its own updates in every run' do
      %i[device api_key].each do |method|
        expect(grok.settings(method)).to eq('config.toml' => "[cli]\nauto_update = false\n")
      end
    end

    it 'reads "Not signed in" from its JSON error' do
      probe = grok.probe(fixture('grok_no_login.txt'), 1)
      expect(probe).to have_attributes(ok: false, expired: true)
      expect(probe.error).to start_with('Not signed in. To authenticate without a browser, run:')
    end

    it 'runs headless with -p taking the prompt' do
      expect(grok.headless('hi')).to eq(%w[grok -p hi --output-format json --always-approve])
    end
  end

  describe 'agy' do
    let(:agy) { adapter('agy') }

    it 'picks Google OAuth in the login menu by itself' do
      expect(agy.read(screen(fixture('agy_welcome.txt')))).to have_attributes(reply: 'Enter',
                                                                              input: false)
    end

    it 'joins the link the TUI wrapped across lines' do
      sign = agy.read(screen(fixture('agy_sign_in.txt')))
      print_url = fixture('agy_print_sign_in.txt')[%r{(https://accounts\.google\.com/\S+)}, 1]
      expect(sign).to have_attributes(url: print_url, input: true, reply: nil)
    end

    # An 80x24 pane: the link wraps over ten lines and the TUI scrolls, with its footer
    # under the rule. The footer is not part of the link.
    it 'joins a link wrapped at 80 columns, and leaves the scroll footer out' do
      url = agy.read(screen(fixture('agy_sign_in_80x24.txt'))).url
      expect(url).to start_with('https://accounts.google.com/o/oauth2/auth?')
      expect(url).to end_with('+openid&state=STATE').and include('redirect_uri=')
    end

    # One row fewer and the rule under the link is scrolled away, so the end of the link
    # is not known: no link, rather than one with the footer in its state.
    it 'reads no link when the rule under it is scrolled off the screen' do
      expect(agy.read(screen(fixture('agy_sign_in_scrolled.txt'))).url).to be_nil
    end

    it 'reads the single-line link that print mode shows' do
      sign = agy.read(screen(fixture('agy_print_sign_in.txt')))
      print_url = fixture('agy_print_sign_in.txt')[%r{(https://accounts\.google\.com/\S+)}, 1]
      expect(sign).to have_attributes(url: print_url, input: true)
    end

    it 'offers the Google account sign-in in the TUI, and the API key' do
      expect(agy.logins).to eq(%i[google api_key])
      expect(agy.login(:google).argv).to eq([ 'agy' ])
      expect(agy.credential_files).to eq([ '.gemini/antigravity-cli/antigravity-oauth-token' ])
      expect(agy.settings(:api_key))
        .to eq('.gemini/antigravity-cli/settings.json' => { 'modelProvider' => 'gemini' })
      expect(agy.env).to include('HOME' => '/tmp/acct')
    end

    it 'reads a refused key and a missing key' do
      expect(agy.probe(fixture('agy_bad_key.txt'), 3)).to have_attributes(expired: true)
      expect(agy.probe(fixture('agy_bad_key.txt'), 3).error).to include('API key not valid')
      expect(agy.probe(fixture('agy_no_key.txt'),
                       1).error).to include('GEMINI_API_KEY environment variable is not set')
      expect(agy.probe({ status: 'SUCCESS', response: 'ok' }.to_json, 0).ok).to be(true)
    end

    it 'fails a sign-in the CLI gave up on' do
      failure = agy.read(screen(fixture('agy_print_sign_in.txt'))).failure
      expect(failure).to include('authentication failed or timed out')
    end

    # The Google sign-in in the TUI at 1.2.11, in a 500x24 tmux pane on Linux, as
    # Enable's sign-in job starts it. The TUI waited past 130 s with no timeout
    # (print mode gives up after 60 s). No real code was entered.
    describe 'Google sign-in (spec/fixtures/cli/login)' do
      def login(name) = fixture("login/#{name}")

      it 'picks Google OAuth, then shows the link and waits for the code' do
        expect(agy.read(screen(login('agy_tui_menu.txt')))).to have_attributes(reply: 'Enter')
        sign = agy.read(screen(login('agy_tui_url.txt')))
        expect(sign.url).to start_with('https://accounts.google.com/o/oauth2/auth?access_type=offline')
        expect(sign.url).to end_with('+openid&state=c3RhdGUtZml4dHVyZQ')
        expect(sign.url).to include('redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth')
        expect(sign).to have_attributes(input: true, reply: nil, done: false, failure: nil)
      end

      it 'fails a wrong code at once, though the TUI stays open' do
        sign = agy.read(screen(login('agy_tui_wrong_code.txt')))
        expect(sign.failure).to eq('The sign-in was refused (token exchange failed: oauth2: ' \
                                   '"invalid_grant" "Bad Request"). Start again for a new link.')
        expect(sign.done).to be(false)
      end

      # Signed in (here with a key), the TUI goes on to its first-run screens. The
      # login files are captured then; a missing one fails the capture loudly.
      it 'is done once the TUI goes past the sign-in' do
        expect(agy.read(screen(login('agy_tui_signed_in.txt')))).to have_attributes(done: true,
                                                                                    failure: nil)
        expect(agy.read(screen(login('agy_tui_menu.txt'))).done).to be(false)
      end

      it 'says why print mode gave up' do
        expect(agy.read(screen(login('agy_print_wrong_code.txt'), 1)).failure)
          .to include('token exchange failed: oauth2: "invalid_grant"')
        expect(agy.read(screen(login('agy_print_timeout.txt'), 1)).failure)
          .to include('authentication timed out')
      end
    end
  end

  # spec/fixtures/cli/login: each CLI's headless probe at its VERSION on a Linux host,
  # each in a fresh home: no login, a garbage login file, a well-formed login with
  # made-up tokens (stale), a made-up key or token, and a made-up key with the
  # network gone (HTTPS_PROXY at a closed port).
  describe 'omp' do
    let(:omp) { adapter('omp') }

    it 'runs on an OpenAI key or an ai& key, with its agent dir in the account home' do
      expect(omp.logins).to eq(%i[api_key aiand])
      expect([ omp.key_login?(:api_key), omp.key_login?('aiand'),
              adapter('claude').key_login?(:aiand) ]).to eq([ true, true, false ])
      expect(omp.env).to eq('PI_CODING_AGENT_DIR' => '/tmp/acct')
      expect(omp.secret_env('sk-x', method: :api_key)).to eq('OPENAI_API_KEY' => 'sk-x')
      expect { omp.login(:device) }.to raise_error(Harness::Error, /no device sign-in/)
    end

    it 'runs on an ai& key: its key and server in the env, a models.yml defaulting to ai&' do
      expect(omp.secret_env('aiand-x', method: :aiand))
        .to eq('ENBL_OMP_API_KEY' => 'aiand-x', 'ENBL_OMP_BASE_URL' => 'https://api.aiand.com/v1')
      expect(omp.secret_env('', method: :aiand)).to eq({})
      files = omp.settings(:aiand)
      expect(files['models.yml']).to include('baseUrl: "https://api.aiand.com/v1"',
                                             'apiKey: ENBL_OMP_API_KEY',
                                             '- id: "moonshotai/kimi-k3.1-pro"')
      expect(files['models.yml']).not_to include('aiand-x')
      expect(files['config.yml'])
        .to eq(%(modelRoles:\n  default: "enable/moonshotai/kimi-k3.1-pro"\n))
      expect(omp.settings(:api_key)).to eq({})
    end

    it "takes the ai& address from its provider entry" do
      allow(ProviderConfig).to receive(:api_base).with(:aiand).and_return("https://aiand.example/v1")
      expect(omp.secret_env("aiand-x", method: :aiand)).to include("ENBL_OMP_BASE_URL" => "https://aiand.example/v1")
      expect(omp.settings(:aiand)["models.yml"]).to include('baseUrl: "https://aiand.example/v1"')
    end

    it 'probes in print mode with JSON events and no tools' do
      expect(omp.headless('hi')).to eq(%w[omp -p --mode json --no-title --no-tools hi])
      expect(omp.headless('hi', model: 'gpt-5.2').last(3)).to eq(%w[--model gpt-5.2 hi])
    end

    it 'is ok when the last reply ended, and reads a refused key from it' do
      answer = { role: 'assistant', content: [ { type: 'text', text: 'ok' } ], stopReason: 'stop' }
      reply = { type: 'message_end', message: answer }
      expect(omp.probe("#{reply.to_json}\n", 0).ok).to be(true)
      probe = omp.probe(fixture('login/omp_bad_key.jsonl'), 1)
      expect(probe.error).to start_with('401 Incorrect API key provided')
    end

    it 'installs its pinned Linux binary' do
      expect(omp.install).to include('releases/download/v18.22.0/omp-linux-x64')
      expect(omp.installed?('omp/18.22.0')).to be(true)
    end
  end

  describe 'expired logins' do
    def login(name) = fixture("login/#{name}")

    {
      'claude' => %w[no_login.json garbage_login.json stale_login.json bad_token.json
                     bad_key.json],
      'codex' => %w[no_login.jsonl garbage_login.jsonl stale_login.jsonl bad_key.jsonl],
      'cursor' => %w[no_login.txt garbage_login.txt bad_key.txt],
      'grok' => %w[no_login.txt garbage_login.txt bad_key.txt],
      'agy' => %w[no_login.txt garbage_login.txt bad_key.txt],
      'omp' => %w[bad_key.jsonl]
    }.each do |name, cases|
      cases.each do |kase|
        it "calls #{name} #{kase} expired" do
          probe = adapter(name).probe(login("#{name}_#{kase}"), 1)
          expect(probe).to have_attributes(ok: false, expired: true, rate_limited: false)
          expect(adapter(name).expired?(login("#{name}_#{kase}"))).to be(true)
        end
      end
    end

    it 'reads the stream Enable probes Claude Code with' do
      expect(adapter('claude').expired?(login('claude_no_login_stream.jsonl'))).to be(true)
    end

    # Network failures are real captures; the rate-limit texts are approximated (no
    # account was near its limit), from each CLI's own strings where it has them.
    limits = {
      'claude' => [ { is_error: true, result: "You've hit your limit · resets 3pm (UTC)" },
                   { is_error: true, result: 'API Error: 429 rate_limit_error' } ],
      'codex' => [ { type: 'turn.failed',
                    error: { message: "You've hit your usage limit. Try again at 3:05 PM." } } ],
      'cursor' => [ "Error: You've hit your usage limit. Resets Oct 1." ],
      'grok' => [ { type: 'error', message: 'rate limit exceeded (429)' } ],
      'agy' => [ { status: 'ERROR', error: 'Error 429, Message: Resource has been exhausted ' \
                                          '(e.g. check quota)., Status: RESOURCE_EXHAUSTED' } ]
    }
    networks = { 'claude' => [ 'claude_network.json', 1 ], 'codex' => [ 'codex_network.jsonl', 124 ],
                 'cursor' => [ 'cursor_network.txt', 1 ], 'grok' => [ nil, 124 ],
                 'agy' => [ 'agy_network.txt', 124 ] }
    networks.each do |name, (file, exit_status)|
      it "does not call a #{name} network error or rate limit expired" do
        network = adapter(name).probe(file ? login(file) : '', exit_status)
        expect(network).to have_attributes(ok: false, expired: false)
        limits.fetch(name).each do |limit|
          probe = adapter(name).probe(limit.is_a?(String) ? limit : limit.to_json, 1)
          expect(probe).to have_attributes(ok: false, expired: false, rate_limited: true)
        end
      end
    end

    it 'calls a usage probe expired when the login is gone' do
      http = ->(_url, _headers) { login('codex_usage_stale.json') }
      files = StringIO.new.tap do |io|
        json = { tokens: { access_token: 'a' } }.to_json
        Zlib::GzipWriter.wrap(io) { |gz| Gem::Package::TarWriter.new(gz) { _1.add_file_simple('auth.json', 0o600, json.bytesize) { |f| f.write(json) } } }
      end.string
      codex = adapter('codex')
      error = codex.limits({}, files: files, http: http).error
      expect(error).to match(/Could not parse your authentication token/)
      expect(codex.expired?(error)).to be(true)
      expect(adapter('grok').expired?(login('grok_usage_no_login.txt'))).to be(true)
      expect(adapter('agy').expired?(login('agy_quota_no_login.txt'))).to be(true)
      expect(adapter('agy').limits({ quota: login('agy_quota_no_login.txt') }).windows).to eq({})
    end
  end

  it 'redacts token-shaped strings even when no secret is named' do
    expect(adapter('grok').redact('key xai-abcdefghijk and ya29.a0AfB_xyz'))
      .to eq('key [hidden] and [hidden]')
  end

  describe Harness::Window do
    let(:executor) do
      Class.new do
        attr_reader :calls

        def initialize(output = '') = (@calls = []) && (@output = output)

        def run(command, stdin: nil, deadline: 60)
          @calls << [ command, stdin, deadline ]
          @output
        end
      end
    end

    it 'starts the launch in its own 0700 dir and keeps the pane after exit' do
      exe = executor.new
      launch = Harness::Launch.new(argv: %w[codex login --device-auth],
                                            env: { 'CODEX_HOME' => '/tmp/a' })
      described_class.new(exe, 'codex-auth-1').start(launch, dir: '/tmp/a')
      command, stdin = exe.calls.last
      expect(command)
        .to start_with('mkdir -m 700 /tmp/a && tmux new-session -d -s codex-auth-1 -x 500 -y 24 ')
      expect(command).to end_with('\\; set-option -t codex-auth-1 remain-on-exit on')
      expect(stdin).to be_nil
    end

    it 'pastes through stdin into its own buffer, never on the command line' do
      exe = executor.new
      described_class.new(exe, 'agy-auth-1').type('4/0Ab-code')
      command, stdin = exe.calls.last
      expect(stdin).to eq('4/0Ab-code')
      expect(command).not_to include('4/0Ab-code')
      expect(command).to include('load-buffer -b agy-auth-1 -', 'paste-buffer -d -b agy-auth-1')
      expect { described_class.new(exe, 'agy-auth-1').type("x\ntmux kill-server") }.to raise_error(Harness::Error)
    end

    it 'reads the pane and the exit status once the CLI has exited' do
      expect(described_class.new(executor.new("1:3\nbye\n"),
                                 'w').read).to have_attributes(text: "bye\n", exit_status: 3)
      expect(described_class.new(executor.new("0:\nhi\n"), 'w').read.exit_status).to be_nil
    end

    it 'refuses a name that could reach the shell' do
      expect { described_class.new(executor.new, 'a;rm -rf ~') }.to raise_error(Harness::Error)
    end
  end

  describe Harness::LocalExecutor do
    it 'runs a command with stdin and raises on failure or deadline' do
      exe = described_class.new
      expect(exe.run('cat', stdin: 'hello')).to eq('hello')
      expect { exe.run('echo nope >&2; exit 3') }.to raise_error(Harness::Error, 'nope')
      expect do
        exe.run('sleep 5', deadline: 0.2)
      end.to raise_error(Harness::Error, /timed out/)
    end
  end
end

# Each CLI's plan limits and account, from the screens in spec/fixtures/cli/limits
# (captured on the runner with signed-in accounts; see its README).
RSpec.describe Harness::Limits do
  def fixture(name)
    File.read(File.join(__dir__, '..', 'fixtures', 'cli', 'limits', name), encoding: 'UTF-8')
  end

  def adapter(name) = Harness[name, home: '/tmp/acct']
  def reading(...) = Harness::Reading.new(...)
  def window(used, reset) = { 'utilization' => used, 'resetsAt' => reset }

  # The gzipped tar of login files that a host captures after a run.
  def login_tar(files)
    io = StringIO.new
    Zlib::GzipWriter.wrap(io) do |gz|
      Gem::Package::TarWriter.new(gz) do |tar|
        files.each do |path, json|
          text = json.to_json
          tar.add_file_simple(path, 0o600, text.bytesize) { |file| file.write(text) }
        end
      end
    end
    io.string
  end

  let(:now) { Time.new(2026, 9, 26, 12, 0, 0, '+00:00') }

  before { allow(Time).to receive(:now).and_return(now) }

  it 'is empty for a CLI that reports nothing' do
    expect(Harness::Adapter.new(home: '/tmp/acct').limits({})).to eq(described_class.new)
  end

  it 'says which login methods a probe reads limits for' do
    methods = Harness.names.to_h { |name| [ name, adapter(name).logins.select { adapter(name).limits?(_1) } ] }
    expect(methods).to eq('claude' => %i[device token api_key], 'codex' => %i[device],
                          'cursor' => %i[device], 'grok' => %i[device], 'agy' => %i[google],
                          'omp' => [])
  end

  describe 'claude' do
    let(:claude) { adapter('claude') }
    let(:stream) { fixture('claude_stream.jsonl') }

    it 'probes with stream-json, which has the windows, and reads auth status beside it' do
      expect(claude.probe_launch.argv)
        .to eq([ 'claude', '-p', 'reply ok', '--output-format', 'stream-json', '--verbose' ])
      expect(claude.readings).to eq([ reading(name: :auth, argv: %w[claude auth status --json]) ])
    end

    it 'reads the windows from the stream and the account from auth status' do
      limits = claude.limits({ probe: stream, auth: fixture('claude_auth_status.json') })
      windows = { 'five_hour' => window(0.24, 1_790_403_600),
                  'seven_day' => window(0.07, 1_790_578_800) }
      expect(limits).to eq(described_class.new(windows: windows, email: 'user@example.com',
                                               org: 'Example Org', plan: 'max',
                                               org_id: '00000000-0000-0000-0000-000000000000'))
    end

    # A setup-token has inference scope only: auth status names no account, but the SDK's
    # debug log of the probe's own call shows the organization that answered it.
    it 'reads the organization id of a setup-token from the probe call it logged' do
      expect(claude.probe_launch.env).to include('ANTHROPIC_LOG' => 'debug')
      probe = "#{fixture('claude_debug_response.txt')}#{stream}"
      limits = claude.limits({ probe: probe, auth: fixture('claude_auth_status_token.json') })
      expect(limits).to have_attributes(org_id: '00000000-0000-0000-0000-000000000000',
                                        email: nil, org: nil)
      expect(claude.probe(probe, 0)).to have_attributes(ok: true)
    end

    it 'leaves the debug log out of a failed probe' do
      failed = "#{fixture('claude_debug_response.txt')}Error: the model is not available\n"
      probe = claude.probe(failed, 1)
      expect(probe.error).to eq('Error: the model is not available')
    end

    # The full sign-in, once, only to read who the account is; the host keeps the setup-token.
    describe 'identify' do
      def screen(text, exit = nil) = Harness::Screen.new(text: text, exit_status: exit)

      it 'is claude auth login in the account home' do
        expect(claude.identify.argv).to eq(%w[claude auth login --claudeai])
        expect(claude.identify.env).to include('CLAUDE_CONFIG_DIR' => '/tmp/acct')
        expect(adapter('codex').identify).to be_nil
      end

      it 'shows the link and waits for the code, and is done when the CLI exits 0' do
        sign = claude.read_identify(screen(fixture('claude_auth_login.txt')))
        expect(sign.url).to start_with('https://claude.com/cai/oauth/authorize?code=true&client_id=')
        expect(sign.url).to end_with('state=X')
        expect(sign).to have_attributes(input: true, done: false, failure: nil)
        expect(claude.read_identify(screen(fixture('claude_auth_login.txt'), 0)).done).to be(true)
        refused = screen("OAuth error: Request failed with status code 400\n", 1)
        expect(claude.read_identify(refused).failure).to include('OAuth error: Request failed')
      end
    end

    it 'has no account for a setup-token login, which auth status does not name' do
      limits = claude.limits({ probe: stream, auth: fixture('claude_auth_status_token.json') })
      expect(limits).to have_attributes(email: nil, org: nil, plan: nil)
      expect(limits.windows.keys).to eq(%w[five_hour seven_day])
    end

    it 'reads the result line of the stream as the probe' do
      probe = claude.probe(stream, 0)
      expect(probe).to have_attributes(ok: true)
      expect(probe.usage).to be_a(Hash)
    end

    it 'gives what the CLI printed besides the stream when it has no result line' do
      probe = claude.probe("{\"type\":\"system\"}\nNot logged in · Please run /login\n", 1)
      expect(probe).to have_attributes(ok: false, expired: true,
                                       error: 'Not logged in · Please run /login')
    end
  end

  describe 'codex' do
    let(:codex) { adapter('codex') }
    let(:claims) do
      orgs = [ { 'title' => 'Other', 'is_default' => false },
              { 'title' => 'Example Org', 'is_default' => true } ]
      { 'email' => 'user@example.com',
        'https://api.openai.com/auth' => { 'chatgpt_account_id' => 'acct-1',
                                           'chatgpt_plan_type' => 'plus',
                                           'organizations' => orgs } }
    end
    let(:files) do
      id_token = [ 'e30', Base64.urlsafe_encode64(claims.to_json, padding: false), 'sig' ].join('.')
      tokens = { 'access_token' => 'codex-access', 'id_token' => id_token }
      login_tar('auth.json' => { 'tokens' => tokens })
    end
    let(:body) do
      five = { used_percent: 40, limit_window_seconds: 18_000, reset_at: 1_790_403_600 }
      week = { used_percent: 9, limit_window_seconds: 604_800, reset_at: 1_790_948_333 }
      spark = { used_percent: 99, limit_window_seconds: 18_000, reset_at: 1 }
      { plan_type: 'plus', rate_limit: { primary_window: five, secondary_window: week,
                                         additional_rate_limits: [ spark ] } }
    end

    it 'asks the usage endpoint with the refreshed login; the id_token names the account' do
      asked = []
      http = ->(url, headers) { (asked << [ url, headers ]) && body.to_json }
      limits = codex.limits({ probe: '' }, files: files, http: http)
      expect(asked.first).to match([ Harness::CodexProbe::WHAM_URL,
                                    hash_including('Authorization' => 'Bearer codex-access',
                                                   'chatgpt-account-id' => 'acct-1') ])
      windows = { 'five_hour' => window(0.4, 1_790_403_600),
                  'seven_day' => window(0.09, 1_790_948_333), 'extra_five_hour' => window(0.99, 1) }
      expect(limits).to eq(described_class.new(windows: windows, email: 'user@example.com',
                                               org: 'Example Org', plan: 'plus'))
    end

    it 'says why the endpoint gave no limits, and still names the account' do
      http = ->(*) { { error: { message: 'token expired' } }.to_json }
      expect(codex.limits({ probe: '' }, files: files, http: http))
        .to have_attributes(windows: {}, error: 'token expired', email: 'user@example.com',
                            plan: 'plus')
    end

    it 'keeps the additional limits (one model each) apart from the plan windows' do
      limits = codex.limits({ probe: '' }, files: files, http: ->(*) { body.to_json })
      expect(limits.windows['extra_five_hour']).to eq(window(0.99, 1))
    end

    it 'takes the login files as a Hash of path and text, as a desktop host reads them' do
      text = { 'tokens' => { 'access_token' => 'codex-access' } }.to_json
      limits = codex.limits({}, files: { 'auth.json' => text }, http: ->(*) { body.to_json })
      expect(limits.windows.keys).to eq(%w[five_hour seven_day extra_five_hour])
    end

    it 'reads nothing for a key login, which has no files' do
      limits = codex.limits({ probe: '' }, http: ->(*) { raise 'not asked' })
      expect(limits).to eq(described_class.new)
    end
  end

  describe 'cursor' do
    let(:cursor) { adapter('cursor') }
    let(:about) { fixture('cursor_about.txt') }

    it 'reads about headless, and /usage in the TUI, which trusts the workspace unasked' do
      steps = [ [ '/usage', 2 ], [ 'Enter', 2 ], [ 'Enter', 9 ] ]
      usage = reading(name: :usage, argv: %w[cursor-agent --trust], keys: steps)
      expect(cursor.readings).to eq([ reading(name: :about, argv: %w[cursor-agent about]), usage ])
    end

    it 'reads the month from /usage, and the account and plan from about' do
      limits = cursor.limits({ probe: '', about: about, usage: fixture('cursor_usage.txt') })
      reset = Time.new(2026, 10, 7).to_i
      windows = { 'month' => window(0.1, reset), 'auto_month' => window(0.12, reset),
                  'api_month' => window(0.0, reset), 'on_demand_month' => window(0.0, reset) }
      expect(limits).to eq(described_class.new(windows: windows, email: 'user@example.com',
                                               plan: 'Ultra'))
    end

    it 'says why when the TUI did not show /usage' do
      limits = cursor.limits({ probe: '', about: about, usage: 'Workspace Trust Required' })
      expect(limits).to have_attributes(windows: {}, email: 'user@example.com',
                                        error: 'The cursor-agent /usage screen showed no usage.')
    end
  end

  describe 'grok' do
    let(:grok) { adapter('grok') }
    let(:files) do
      account = { 'email' => 'user@example.com', 'team_id' => 't-1' }
      login_tar('auth.json' => { 'https://auth.x.ai::00000000' => account })
    end

    it 'reads /usage in the TUI' do
      steps = [ [ '/usage', 0 ], [ 'Enter', 6 ] ]
      expect(grok.readings)
        .to eq([ reading(name: :usage, argv: %w[grok --disable-web-search], keys: steps, start: 13) ])
    end

    it 'reads the week and plan from /usage, and the account from its login file' do
      limits = grok.limits({ probe: '', usage: fixture('grok_usage.txt') }, files: files)
      week = window(0.0, Time.new(2026, 10, 2, 10, 38).to_i)
      expect(limits).to eq(described_class.new(windows: { 'seven_day' => week },
                                               email: 'user@example.com', plan: 'SuperGrok Heavy'))
    end

    it 'takes a reset that looks past as next year' do
      panel = fixture('grok_usage.txt').sub('October 2, 10:38', 'January 3, 09:00')
      expect(grok.limits({ usage: panel }).windows.dig('seven_day', 'resetsAt'))
        .to eq(Time.new(2027, 1, 3, 9, 0).to_i)
    end
  end

  describe 'agy' do
    let(:agy) { adapter('agy') }

    def google_login(claims)
      id_token = [ 'e30', Base64.urlsafe_encode64(claims.to_json, padding: false), 'sig' ].join('.')
      login_tar(Harness::Agy::CREDENTIAL_FILES.first => { 'id_token' => id_token })
    end

    it 'reads each pool from -p=/quota, and the account from the Google login' do
      files = google_login('email' => 'user@example.com', 'name' => 'User', 'hd' => 'example.com')
      limits = agy.limits({ probe: '', quota: fixture('agy_quota.txt') }, files: files)
      expect(agy.readings).to eq([ reading(name: :quota, argv: Harness::AGY_CMD),
                                  reading(name: :models, argv: %w[agy models]) ])
      windows = { 'gemini_seven_day' => window(0.01, Time.utc(2026, 10, 3, 12, 52, 18).to_i),
                  'claude_seven_day' => window(0.0, Time.utc(2026, 10, 3, 13, 16, 42).to_i) }
      expect(limits).to eq(described_class.new(windows: windows, email: 'user@example.com',
                                               org: 'example.com'))
    end

    it 'names no organization for a personal Google account, which has no hd' do
      files = google_login('email' => 'user@gmail.com')
      expect(agy.limits({ quota: fixture('agy_quota.txt') }, files: files))
        .to have_attributes(email: 'user@gmail.com', org: nil, plan: nil)
    end

    it 'says why when the quota screen has not both pools' do
      expect(agy.limits({ quota: fixture('agy_quota.txt').lines.first }).error)
        .to eq('agy -p=/quota showed no quota.')
    end

    it 'reads the models the login serves from agy models, with no effort suffix' do
      expect(agy.models(fixture('agy_models.txt')))
        .to eq(%w[gemini-4-neon gemini-4-carbon gemini-4-hydrogen gemini-pro-orchestrator-neon
                  gemini-pro-orchestrator gemini-pro-orchestrator-argon claude-opus-5-5
                  claude-sonnet-5-5])
    end

    it 'lists no models when agy models names none' do
      signed_out = "Fetching available models...\nError: Please sign in to view available models.\n"
      expect(agy.models(signed_out)).to be_nil
      expect(agy.models(nil)).to be_nil
      expect(adapter('codex').models(fixture('agy_models.txt'))).to be_nil
    end
  end
end
