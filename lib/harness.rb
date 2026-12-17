# frozen_string_literal: true

require "json"
require "open3"
require "rubygems/package"
require "shellwords"
require "stringio"
require "time"
require "zlib"
require_relative "harness/version"

# Secrets never go on a command line (a shared host shows it to ps): #secret_env reaches the CLI through stdin.
module Harness
  class Error < StandardError; end

  ANSI = %r{\e\[[0-9;?]*[ -/]*[@-~]|\e\][^\a\e]*(?:\a|\e\\)|\e[()][0-9A-Za-z]}

  def self.utf8(text) = text.to_s.dup.force_encoding(Encoding::UTF_8).scrub.gsub(ANSI, "")

  def self.names = ADAPTERS.keys

  def self.[](name, **) = ADAPTERS.fetch(name.to_s) { raise(Error, "unknown CLI: #{name}") }.new(**)

  Screen = Data.define(:text, :exit_status) do
    def initialize(text:, exit_status: nil) = super(text: Harness.utf8(text), exit_status: exit_status)

    def inspect = "#<Screen #{text.bytesize} bytes exit=#{exit_status.inspect}>"
    def to_a = [ text, exit_status ]
    alias_method :to_s, :inspect
  end

  # done: the CLI finished and its login files should be on disk (verify with a probe).
  Sign = Data.define(:url, :code, :input, :reply, :secret, :done, :failure, :lines) do
    def initialize(url: nil, code: nil, input: false, reply: nil, secret: nil, done: false,
                   failure: nil, lines: []) = super

    def inspect =
      "#<Sign url=#{!url.nil?} code=#{!code.nil?} input=#{input} " \
        "secret=#{secret ? '[hidden]' : 'nil'} done=#{done} failure=#{failure.inspect}>"
    alias_method :to_s, :inspect
  end

  Probe = Data.define(:ok, :error, :expired, :rate_limited, :until, :usage) do
    def initialize(ok:, error: nil, expired: false, rate_limited: false, until: nil, usage: nil) # rubocop:disable Naming/MethodParameterName
      super
    end
  end

  WINDOW_NAMES = { "5h" => "five_hour", "weekly" => "seven_day" }.freeze

  # windows: a window (a CLI with several pools prefixes the pool: gemini_five_hour) => used share 0-1 and reset epoch.
  Limits = Data.define(:windows, :email, :org, :plan, :org_id, :error) do
    def initialize(windows: {}, email: nil, org: nil, plan: nil, org_id: nil, error: nil) = super

    def self.window(used_pct, reset_at) = { "utilization" => used_pct / 100.0, "resetsAt" => reset_at }
  end

  # A step is [text, seconds to wait after it]; text is a tmux key name (Window::KEYS) or typed as it is.
  Reading = Data.define(:name, :argv, :keys, :start) do
    def initialize(name:, argv:, keys: nil, start: 12) = super

    def tui? = !keys.nil?
  end

  Launch = Data.define(:argv, :env) do
    def shell = Shellwords.join([ "env", *env.map { |key, value| "#{key}=#{value}" }, *argv ])
  end

  class Adapter
    # Hosts offer only logins confirmed against the real CLI.
    LOGINS = {}.freeze
    KEY_LOGINS = %i[api_key].freeze
    PASTES_CODE = false
    # Each adapter lists its CLI's own words (spec/fixtures/cli/login), so a rate limit is never read as an expired login.
    EXPIRED = /(?!)/
    TOKEN = /\b(?:sk-[\w-]{8,}|xai-[\w-]{8,}|key_[\w-]{8,}|AIza[\w-]{20,}|ya29\.[\w.-]+|
               eyJ[\w-]+\.[\w.-]+)/x
    RATE_LIMITED = Regexp.union(/usage limit|hit your limit|rate[ _-]?limit/i, /\b429\b|too many requests|quota|exhausted/i)
    PROBE_PROMPT = "reply ok"
    SPAN_SECONDS = { "h" => 3600, "m" => 60, "s" => 1 }.freeze

    attr_reader :home, :platform

    def initialize(home:, platform: RUBY_PLATFORM)
      @home = home
      @platform = platform
    end

    def name = self.class::NAME
    def label = self.class::LABEL

    def pastes_code? = self.class::PASTES_CODE
    def logins = self.class::LOGINS.select { |_, confirmed| confirmed }.keys
    def key_login?(method) = self.class::KEY_LOGINS.include?(method.to_sym)

    def env = { self.class::HOME_ENV => home }

    # Deliver through stdin, never a command line.
    def secret_env(secret, method: :api_key) = secret.to_s.empty? ? {} : { key_env(method) => secret.to_s }

    def key_env(_method) = self.class::KEY_ENV

    # CLIs refresh tokens, so the files are captured again after each run.
    def credential_files = self.class::CREDENTIAL_FILES

    # Merged into files under #home, never overwritten.
    def settings(_method) = {}

    def login(method = :device)
      raise(Error, "#{name} has no #{method} sign-in") unless self.class::LOGINS.key?(method)

      Launch.new(argv: self.class::LOGIN_ARGV, env: env.merge(self.class::LOGIN_ENV))
    end

    # The CLI exiting 0 means its files are written.
    def read(screen)
      text = screen.text
      Sign.new(url: url(text), code: code(text), input: input?(text),
               reply: reply(text), done: done?(screen),
               failure: failure(screen), lines: last_lines(text))
    end

    def headless(prompt, model: nil) = raise NotImplementedError

    def probe_launch = Launch.new(argv: headless(PROBE_PROMPT), env: env.merge(probe_env))

    def probe_env = {}

    # A second sign-in, only to read who the account is, for a login that cannot tell; the host keeps the first login.
    def identify = nil

    def read_identify(screen) = read(screen)

    def probe(output, exit_status, secrets: [])
      text = redact(Harness.utf8(output), *secrets)
      error = error_in(text, exit_status)
      return Probe.new(ok: true) unless error

      Probe.new(ok: false, error: error[0, 500], expired: expired?(error),
                rate_limited: error.match?(self.class::RATE_LIMITED), until: reset_at(error))
    end

    def readings = []

    def limits?(_method) = false

    # outputs: { probe: output, <reading name> => output }; files: the gzipped tar of #credential_files after the run.
    def limits(_outputs, **) = Limits.new

    def models(_output) = nil

    def expired?(text) = Harness.utf8(text).match?(self.class::EXPIRED)

    # Codex echoes a rejected key into its error.
    def redact(text, *secrets)
      out = Harness.utf8(text)
      secrets.map(&:to_s).select { |s| s.length >= 6 }.each { |s| out = out.gsub(s, "[hidden]") }
      out.gsub(TOKEN, "[hidden]")
    end

    def install = self.class::INSTALL

    def version_command = "#{self.class::CMD} --version"

    private

    def url(text) = text[self.class::URL, 1]
    def code(_text) = nil
    def input?(_text) = false
    def reply(_text) = nil
    def done?(screen) = screen.exit_status&.zero? || false

    def failure(screen)
      return if screen.exit_status.nil? || screen.exit_status.zero?

      "The CLI exited with status #{screen.exit_status} before the sign-in finished."
    end

    def error_in(text, exit_status)
      return if exit_status&.zero? && !text.strip.empty?

      tail = text.lines.map(&:strip).reject(&:empty?).last(3).join(" ")
      return tail unless tail.empty?

      "The CLI exited with status #{exit_status.inspect} and printed nothing."
    end

    # A clock time with no date ("3:05 PM") is the next one to come, not one gone by.
    def reset_at(text)
      span = text[/(?:try again|resets?) in\s+((?:\d+\s*[hms]\s*)+)/i, 1]
      return Time.now + span_seconds(span) if span

      stamp = text[/(?:try again at|resets?(?: at| on)?)\s+([^.,;)]+)/i, 1] or return
      time = Time.parse(stamp)
      time < Time.now && !stamp.match?(/\d{4}|\b[A-Z][a-z]{2}\b/) ? time + 86_400 : time
    rescue ArgumentError
      nil
    end

    def span_seconds(span) = span.scan(/(\d+)\s*([hms])/i).sum { |n, unit| n.to_i * SPAN_SECONDS[unit.downcase] }

    def last_lines(text, count = 8) = text.lines.map(&:rstrip).reject { |l| l.strip.empty? }.last(count).map { |l| redact(l) }

    def events(text)
      text.lines.filter_map do |line|
        event = JSON.parse(line)
        event if event.is_a?(Hash)
      rescue JSON::ParserError
        nil
      end
    end

    def optional(flag, value) = value.nil? || value.to_s.empty? ? [] : [ flag, value.to_s ]

    def login_json(files, path)
      return unless files
      return files[path] && JSON.parse(files[path]) if files.is_a?(Hash)

      Gem::Package::TarReader.new(Zlib::GzipReader.new(StringIO.new(files))) do |tar|
        entry = tar.find { |e| e.full_name.delete_prefix("./") == path }
        return entry && JSON.parse(entry.read)
      end
    rescue Zlib::Error, Gem::Package::Error, JSON::ParserError
      nil
    end

    # A time that looks a day or more past is next year's.
    def reset_time(text, zone)
      time = zone.parse(text.to_s)&.to_time or return
      time = Time.new(time.year + 1, time.month, time.day, time.hour, time.min, time.sec, time.utc_offset) if time < Time.now - 86_400
      time.to_i
    rescue ArgumentError
      nil
    end
  end

  # The pane stays after the CLI exits, so its last screen and exit status can still be read.
  class Window
    KEYS = %w[Enter Escape Up Down q].freeze

    attr_reader :name

    def initialize(executor, name)
      raise(Error, "bad window name: #{name.inspect}") unless name.to_s.match?(/\A[\w.-]{1,80}\z/)

      @executor = executor
      @name = name.to_s
    end

    def start(launch, dir: nil, width: 500, height: 24)
      session = Shellwords.escape(@name)
      mkdir = dir ? "mkdir -m 700 #{Shellwords.escape(dir)} && " : ""
      size = "-x #{Integer(width)} -y #{Integer(height)}"
      command = Shellwords.escape(launch.shell)
      run("#{mkdir}tmux new-session -d -s #{session} #{size} #{command} \\; set-option -t #{session} remain-on-exit on")
    end

    def read
      session = Shellwords.escape(@name)
      out = run("tmux display -p -t #{session} '\#{pane_dead}:\#{pane_dead_status}' && tmux capture-pane -p -J -S - -t #{session}")
      state, text = Harness.utf8(out).split("\n", 2)
      dead = state.to_s.start_with?("1:")
      Screen.new(text: text.to_s, exit_status: dead ? state.split(":", 2).last.to_i : nil)
    end

    # Through stdin into a named buffer: a command line is readable with ps, and the unnamed buffer is shared by every window.
    def type(text)
      raise(Error, "refusing to paste control characters") if text.to_s.match?(/[[:cntrl:]]/)

      buffer = Shellwords.escape(@name)
      run("tmux load-buffer -b #{buffer} - && tmux paste-buffer -d -b #{buffer} -t #{buffer} " \
          "&& tmux send-keys -t #{buffer} Enter " \
          "|| { tmux delete-buffer -b #{buffer} 2>/dev/null; exit 1; }", stdin: text.to_s)
    end

    def key(key)
      raise(Error, "unknown key #{key.inspect}") unless KEYS.include?(key.to_s)

      run("tmux send-keys -t #{Shellwords.escape(@name)} #{key}")
    end

    def close(dir: nil)
      rm = dir ? "; rm -rf #{Shellwords.escape(dir)}" : ""
      run("tmux kill-session -t #{Shellwords.escape(@name)} 2>/dev/null#{rm}; true")
    end

    private

    def run(command, stdin: nil) = @executor.run(command, stdin: stdin, deadline: 60)
  end

  # Its own process group, so a deadline stops its children too.
  class LocalExecutor
    def initialize(env: {}) = @env = env

    def run(command, stdin: nil, deadline: 60)
      Open3.popen3(@env, "bash", "-c", command, pgroup: true) do |input, out, err, wait|
        readers = [ out, err ].map { |io| Thread.new { io.read } }
        Thread.new { write(input, stdin) }
        unless wait.join(deadline)
          stop(wait.pid)
          raise(Error, "command timed out after #{deadline}s")
        end
        output, errors = readers.map(&:value)
        unless wait.value.success?
          raise(Error,
                (errors.to_s.strip.empty? ? output : errors).to_s.strip)
        end

        output
      end
    end

    private

    def write(input, stdin)
      input.write(stdin) if stdin
    rescue IOError, Errno::EPIPE
      nil
    ensure
      input.close unless input.closed?
    end

    def stop(pid)
      Process.kill("KILL", -pid)
    rescue Errno::ESRCH
      nil
    end
  end

  module CapacityHelpers
    FIVE_HOUR_MAX = 21_600

    def parse_json(text)
      return nil if text.nil? || text.empty?

      JSON.parse(text)
    rescue JSON::ParserError
      nil
    end

    def window_label(seconds)
      return "?" if seconds.nil?

      seconds <= FIVE_HOUR_MAX ? "5h" : "weekly"
    end

    def parse_pct(text)
      Float(text.delete("%"))
    rescue ArgumentError, TypeError
      nil
    end

    # Codex reset_at is an epoch; agy reset is an ISO-8601 string.
    def reset_human(epoch)
      return "?" if epoch.nil?

      Time.at(epoch).strftime("%b %d %H:%M")
    rescue StandardError
      "?"
    end

    def reset_at(str)
      Time.parse(str).to_i
    rescue StandardError
      nil
    end

    def decode_jwt(jwt)
      payload = jwt.to_s.split(".")[1].to_s
      payload += "=" * (-payload.length % 4)
      JSON.parse(payload.tr("-_", "+/").unpack1("m0"))
    rescue StandardError
      {}
    end
  end

  class CodexProbe
    include CapacityHelpers

    WHAM_URL = "https://chatgpt.com/backend-api/wham/usage"

    def initialize(home, http)
      @home = home
      @http = http
    end

    def seat_from(seat, auth)
      return nil unless auth.is_a?(Hash)

      tokens = auth["tokens"] || {}
      access = tokens["access_token"].to_s
      return nil if access.empty?

      fetch(seat, access, account_id(tokens["id_token"]))
    end

    private

    def fetch(seat, access, acct)
      body = parse_json(@http.call(WHAM_URL, headers(access, acct)))
      return { seat: seat, error: "no data" } unless body
      # A refused token answers {"error": {"message": ...}} with no windows.
      if (error = body["error"])
        return { seat: seat, error: error.is_a?(Hash) ? error["message"].to_s : error.to_s }
      end

      build(seat, body)
    rescue StandardError => e
      { seat: seat, error: e.message }
    end

    def headers(access, acct)
      headers = { "Authorization" => "Bearer #{access}", "Content-Type" => "application/json", "User-Agent" => "codex-cli" }
      headers["chatgpt-account-id"] = acct unless acct.to_s.empty?
      headers
    end

    def build(seat, body)
      rate = body["rate_limit"] || {}
      primary = rate["primary_window"] || {}
      email = body["email"].to_s
      { seat: seat, email: email.empty? ? nil : email,
        person: email.empty? ? seat : email.split("@").first,
        plan: body["plan_type"].to_s,
        weekly_used_pct: primary["used_percent"],
        window: window_label(primary["limit_window_seconds"]),
        reset: primary["reset_at"],
        reset_human: reset_human(primary["reset_at"]),
        extra_windows: extra_windows(rate) }
    end

    # secondary_window plus any additional_rate_limits (the 5h "Spark").
    def extra_windows(rate)
      windows = []
      secondary = rate["secondary_window"]
      windows << window_hash(secondary) if secondary
      Array(rate["additional_rate_limits"]).each do |w|
        windows << window_hash(w).merge(additional: true)
      end
      windows
    end

    def window_hash(win) =
      { window: window_label(win["limit_window_seconds"]),
        used_pct: win["used_percent"],
        reset: win["reset_at"],
        reset_human: reset_human(win["reset_at"]) }

    def account_id(id_token) = decode_jwt(id_token).fetch("https://api.openai.com/auth", {})["chatgpt_account_id"].to_s
  end

  module AntigravityProbe
    extend CapacityHelpers

    module_function

    # nil until both pools show a week: a cold start gives part of them (spec/fixtures/cli/limits/agy_quota.txt).
    def parse(out)
      rows = {}
      out.to_s.each_line do |line|
        parts = line.split("\t").map(&:strip)
        next unless parts.size >= 4 && parts[2].include?("%")

        remaining = parse_pct(parts[2])
        next unless remaining

        (rows[parts[0]] ||= {})[window(parts[1])] = { "used_pct" => (100 - remaining).round(2), "reset_at" => reset_at(parts[3]) }
      end
      classify(rows)
    end

    def window(label)
      return "weekly" if label.include?("Weekly")
      return "5h" if label.include?("Five")

      label
    end

    def classify(rows)
      gemini = rows.keys.find { |g| g.include?("Gemini") }
      claude = rows.keys.find { |g| g.include?("Claude") }
      return nil unless gemini && claude
      return nil unless complete?(rows[gemini]) && complete?(rows[claude])

      { "gemini" => rows[gemini], "claude" => rows[claude] }
    end

    def complete?(pool) = pool.key?("weekly")
  end

  # Only the TUI panel has the account's weekly limit; `grok usage <id>` reports one session's tokens and cost.
  module GrokProbe
    module_function

    def parse(text)
      return nil if text.nil? || text.strip.empty?

      match = text.match(/Weekly limit\s*\(([^)]*)\).*?(\d+)\s*%/m)
      return nil unless match

      { plan: match[1].strip, weekly: { "used_pct" => match[2].to_i, "reset" => reset(text) } }
    end

    def reset(text) = (text[/Resets?:\s*(.+)/i, 1] || "").tr("│┃|╮╯", "").strip
  end

  module CursorProbe
    module_function

    def parse(text)
      return nil if text.nil? || text.strip.empty?

      plan = text[/Usage\s*[•*.-]\s*(\S+)/, 1]
      included = pct(text, "Included")
      return nil unless plan || included

      { plan: plan || "?", included_pct: included, auto_pct: pct(text, "Auto"),
        api_pct: pct(text, "API"),
        on_demand_used: money(text[/On[-\s]?Demand\D*\$([\d.]+)/i, 1]),
        on_demand_limit: money(text[%r{On[-\s]?Demand\D*\$[\d.]+\s*/\s*\$([\d.]+)}i, 1]),
        remaining_usd: money(text[/\$([\d.]+)\s+remaining/i, 1]),
        reset: (text[/Resets?\s+(.+?)\s*$/i, 1] || "").strip }
    end

    def pct(text, label)
      match = text[/#{Regexp.escape(label)}\D*(\d+)\s*%/i, 1]
      match&.to_i
    end

    def money(str)
      str && Float(str)
    rescue ArgumentError
      nil
    end
  end


    AGY_CMD = [ "agy", "--print-timeout", "30s", "-p=/quota" ].freeze

  # Screens and messages below were captured from each CLI at its VERSION (spec/fixtures/cli); recheck on a new version.

  # Runs read CLAUDE_CODE_OAUTH_TOKEN before any credentials file in CLAUDE_CONFIG_DIR.
  class Claude < Adapter
    LABEL = "Claude Code"
    NAME = "claude"
    PASTES_CODE = true
    CMD = "claude"
    LOGINS = { device: true, token: true, api_key: true }.freeze
    HOME_ENV = "CLAUDE_CONFIG_DIR"
    KEY_ENV = "ANTHROPIC_API_KEY"
    TOKEN_ENV = "CLAUDE_CODE_OAUTH_TOKEN"
    CREDENTIAL_FILES = [ ".credentials.json" ].freeze
    INSTALL = "curl -fsSL https://claude.ai/install.sh | bash".freeze
    LOGIN_ARGV = %w[claude setup-token].freeze
    LOGIN_ENV = { "TERM" => "xterm-256color" }.freeze

    # A narrower pane breaks the link at its edge, which -J cannot join: the lines up to the blank one are part of it.
    URL = %r{^\s*(https://\S+/oauth/authorize\?\S+(?:\n\S+)*)}
    PROMPT = "Paste code here if prompted >"
    DONE = "Long-lived authentication token created successfully!"
    # The token breaks at the pane edge the same way.
    TOKEN = /^[ \t]*(sk-ant-oat[\w-]+(?:\n[ \t]*[\w-]+)*)[ \t]*$/
    ERROR = /OAuth error: .*\S/
    # "Failed to authenticate" leads every refusal.
    EXPIRED = Regexp.union("Not logged in · Please run /login", /Failed to authenticate/,
                           /OAuth (?:access )?token (?:is invalid|has expired|has been revoked)/i,
                           /OAuth session expired/, /API key is invalid/, /authentication_error/)

    # The debug log's response headers name the answering organization: the one account fact a setup-token has.
    PROBE_ENV = { "ANTHROPIC_LOG" => "debug" }.freeze
    ORG_HEADER = /"anthropic-organization-id":\s*"(\h{8}-\h{4}-\h{4}-\h{4}-\h{12})"/
    DEBUG_BLOCK = /^\[log_\h+\] .*?^\}\n?/m
    IDENTIFY_ARGV = %w[claude auth login --claudeai].freeze
    VISIT_URL = %r{visit:\s*(https://\S+/oauth/authorize\?\S+)}

    def key_env(method) = method == :api_key ? KEY_ENV : TOKEN_ENV
    def probe_env = PROBE_ENV

    def identify = Launch.new(argv: IDENTIFY_ARGV, env: env.merge(LOGIN_ENV))

    def read_identify(screen)
      text = screen.text
      url = text[VISIT_URL, 1] if text.include?(PROMPT)
      Sign.new(url: url, input: !url.nil?, done: screen.exit_status&.zero? || false,
               failure: identify_failure(text, screen.exit_status), lines: last_lines(text))
    end

    def read(screen)
      text = screen.text
      token = text[TOKEN, 1]&.gsub(/\s/, "") if text.include?(DONE)
      url = text[URL, 1]&.delete("\n") if text.include?(PROMPT)
      Sign.new(url: url, input: !url.nil?, secret: token, done: !token.nil?,
               failure: setup_failure(text, token, screen.exit_status), lines: last_lines(text))
    end

    def headless(prompt, model: nil) = [ "claude", "-p", prompt, "--output-format", "json", *optional("--model", model) ]

    # stream-json carries the rate_limit_event with the plan's windows; json has only the result.
    def probe_launch
      argv = [ "claude", "-p", PROBE_PROMPT, "--output-format", "stream-json", "--verbose" ]
      Launch.new(argv: argv, env: env.merge(probe_env))
    end

    def limits?(_method) = true

    # A setup-token login reports none of these.
    def readings = [ Reading.new(name: :auth, argv: %w[claude auth status --json]) ]

    def limits(outputs, **)
      stream = event(outputs[:probe], "rate_limit_event")
      windows = stream&.dig("rate_limit_info", "unifiedWindows")
      windows = (windows || {}).transform_values { |w| w.slice("utilization", "resetsAt") }
      org_id = Harness.utf8(outputs[:probe])[ORG_HEADER, 1]
      auth = JSON.parse(Harness.utf8(outputs[:auth])[/\{.*\}/m].to_s)
      Limits.new(windows: windows, email: auth["email"], org: auth["orgName"], plan: auth["subscriptionType"], org_id: auth["orgId"] || org_id)
    rescue JSON::ParserError
      Limits.new(windows: windows, org_id: org_id, error: "claude auth status printed no JSON.")
    end

    def probe(output, _exit_status, secrets: [])
      text = redact(Harness.utf8(output), *secrets)
      result = event(text, "result") || events(text.tr("\n", " ")).first
      return no_result(text.gsub(DEBUG_BLOCK, "")) unless result && [ true, false ].include?(result["is_error"])
      return Probe.new(ok: true, usage: result["modelUsage"]) unless result["is_error"]

      error = result["result"].to_s[0, 500]
      Probe.new(ok: false, error: error, expired: expired?(error),
                rate_limited: error.match?(RATE_LIMITED), until: reset_at(error),
                usage: result["modelUsage"])
    end

    private

    def event(text, type) = events(Harness.utf8(text)).reverse.find { |e| e["type"] == type }

    def no_result(text)
      said = text.lines.reject { |line| events(line).any? }.join.strip
      error = said.empty? ? "The CLI did not return a result: #{text[0, 200]}" : said[0, 500]
      Probe.new(ok: false, error: error, expired: expired?(said))
    end

    def identify_failure(text, exit_status)
      if (error = text[ERROR])
        "The sign-in was refused (#{error}). Start again for a new link."
      elsif exit_status&.nonzero?
        "The CLI exited with status #{exit_status} before the sign-in finished."
      end
    end

    def setup_failure(text, token, exit_status)
      if text.include?(DONE) && !token
        "The CLI printed a token that could not be read."
      elsif (error = text[ERROR])
        "The sign-in was refused (#{error}). Start again for a new link."
      elsif exit_status
        "The CLI exited with status #{exit_status} before it printed a token."
      end
    end

    def last_lines(text, count = 8)
      shown = text.gsub(TOKEN) { _1.sub(/sk-ant-.*/m, "[token hidden]") }
      shown.lines.map(&:rstrip).reject { |line| line.strip.empty? }.last(count).map do |line|
        line.gsub(/sk-ant-\S+/, "[token hidden]").sub(/(#{Regexp.escape(PROMPT)}).+/, '\1 [code hidden]')
      end
    end
  end

  # CODEX_HOME must exist; under /tmp the CLI only warns that it will not make helper links.
  class Codex < Adapter
    LABEL = "Codex"
    NAME = "codex"
    CMD = "codex"
    LOGINS = { device: true, api_key: true }.freeze
    HOME_ENV = "CODEX_HOME"
    KEY_ENV = "CODEX_API_KEY"
    CREDENTIAL_FILES = [ "auth.json" ].freeze
    RELEASE = "https://github.com/openai/codex/releases/latest/download/codex-x86_64-unknown-linux-musl.tar.gz".freeze
    INSTALL = '(mkdir -p "$HOME/.local/bin" && cd "$HOME/.local/bin" && ' \
              "curl -fsSL #{RELEASE} | tar xz && mv codex-x86_64-unknown-linux-musl codex)".freeze
    LOGIN_ARGV = %w[codex login --device-auth].freeze
    LOGIN_ENV = {}.freeze
    URL = %r{(https://auth\.openai\.com/codex/device\S*)}
    EXPIRED = Regexp.union(/401 Unauthorized/, /unauthorized \(401\)/, /invalid_api_key/,
                           /could not be refreshed|invalid_refresh_token/, /try signing in again/)

    def headless(prompt, model: nil) =
      [ "codex", "exec", "--skip-git-repo-check", "--dangerously-bypass-approvals-and-sandbox",
       "--json", *optional("-m", model), prompt ]

    def limits?(method) = method == :device

    def limits(_outputs, files: nil, http: nil, **)
      auth = login_json(files, "auth.json") or return Limits.new
      account = account(auth)
      seat = CodexProbe.new(nil, http).seat_from("codex", auth)
      error = seat ? seat[:error] : "auth.json has no access token."
      return Limits.new(**account, error: error) if error

      plan = seat[:plan].to_s.empty? ? account[:plan] : seat[:plan]
      Limits.new(**account, email: account[:email] || seat[:email], windows: windows(seat), plan: plan)
    end

    private

    def code(text) = text[/one-time code[^\n]*\n\s*([A-Z0-9]{4}-[A-Z0-9]{4,6})\s*$/, 1]

    def account(auth)
      claims = CodexProbe.new(nil, nil).decode_jwt(auth.dig("tokens", "id_token"))
      openai = claims.fetch("https://api.openai.com/auth", {})
      org = Array(openai["organizations"]).find { |o| o["is_default"] }
      { email: claims["email"], org: org && org["title"], plan: openai["chatgpt_plan_type"] }
    end

    # The first window of each name counts.
    def windows(seat)
      all = [ { window: seat[:window], used_pct: seat[:weekly_used_pct], reset: seat[:reset] }, *seat[:extra_windows] ]
      all.each_with_object({}) do |w, found|
        key = WINDOW_NAMES[w[:window]] or next
        key = "extra_#{key}" if w[:additional]
        found[key] ||= Limits.window(w[:used_pct], w[:reset]) if w[:used_pct]
      end
    end

    # --json prints one event per line; the run failed when a turn did.
    def error_in(text, exit_status)
      all = events(text)
      failed = all.reverse.find { |e| e["type"] == "turn.failed" }
      return failed.dig("error", "message").to_s if failed
      return if exit_status&.zero? && all.any? { |e| e["type"] == "turn.completed" }

      super
    end
  end

  # macOS keeps the login in the keychain unless AGENT_CLI_CREDENTIAL_STORE=file; the installer takes no version.
  class Cursor < Adapter
    LABEL = "Cursor"
    NAME = "cursor"
    CMD = "cursor-agent"
    LOGINS = { device: true, api_key: true }.freeze
    KEY_ENV = "CURSOR_API_KEY"
    INSTALL = "curl -fsSL https://cursor.com/install | bash"
    LOGIN_ARGV = %w[cursor-agent login].freeze
    LOGIN_ENV = { "NO_OPEN_BROWSER" => "1" }.freeze
    URL = %r{navigate to this link:\s*(https://\S+)}
    EXPIRED = Regexp.union(/Authentication required\. Please run 'agent login'/, /provided API key is invalid/)

    def env
      return { "XDG_CONFIG_HOME" => home } unless darwin?

      { "HOME" => home, "AGENT_CLI_CREDENTIAL_STORE" => "file" }
    end

    def credential_files = [ darwin? ? ".cursor/auth.json" : "cursor/auth.json" ]

    def limits?(method) = method == :device

    # --trust, else a key that answers its directory question is typed into the prompt; /usage needs a second Enter.
    def readings =
      [ Reading.new(name: :about, argv: %w[cursor-agent about]),
       Reading.new(name: :usage, argv: %w[cursor-agent --trust], keys: [ [ "/usage", 2 ], [ "Enter", 2 ], [ "Enter", 9 ] ]) ]

    def limits(outputs, zone: Time, **)
      about = Harness.utf8(outputs[:about])
      account = { email: about[/^User Email\s+(\S+)/, 1], plan: about[/^Subscription Tier\s+(.+?)\s*$/, 1] }
      usage = CursorProbe.parse(Harness.utf8(outputs[:usage]))
      return Limits.new(**account, error: "The cursor-agent /usage screen showed no usage.") unless usage&.dig(:included_pct)

      reset = reset_time(usage[:reset], zone)
      Limits.new(**account, plan: account[:plan] || usage[:plan], windows: month(usage, reset))
    end

    def month(usage, reset)
      limit = usage[:on_demand_limit].to_f
      spend = usage[:on_demand_used].to_f * 100 / limit if limit.positive?
      shares = { "month" => usage[:included_pct], "auto_month" => usage[:auto_pct], "api_month" => usage[:api_pct], "on_demand_month" => spend }
      shares.compact.transform_values { |pct| Limits.window(pct, reset) }
    end

    def headless(prompt, model: nil) =
      [ "cursor-agent", "-p", "--output-format", "json", "--force", "--trust",
       *optional("--model", model), prompt ]

    private

    def darwin? = platform.include?("darwin")

    def error_in(text, exit_status)
      result = events(text).last
      return result["result"].to_s if result && result["is_error"] == true
      return if exit_status&.zero? && result

      super
    end
  end

  # The login expires after 7 days, so it is captured again after every run; a made-up XAI_API_KEY still said "Not signed in".
  class Grok < Adapter
    LABEL = "Grok"
    NAME = "grok"
    CMD = "grok"
    LOGINS = { device: true, api_key: false }.freeze
    HOME_ENV = "GROK_HOME"
    KEY_ENV = "XAI_API_KEY"
    CREDENTIAL_FILES = [ "auth.json" ].freeze
    INSTALL = 'curl -fsSL https://x.ai/cli/install.sh | bash && mkdir -p "$HOME/.local/bin" && ln -sf "$HOME/.grok/bin/grok" "$HOME/.local/bin/grok"'
    LOGIN_ARGV = %w[grok login --device-auth].freeze
    LOGIN_ENV = {}.freeze
    URL = %r{(https://accounts\.x\.ai/oauth2/device\S*)}
    # With no login the TUI (its /usage panel) starts a device sign-in instead.
    EXPIRED = Regexp.union(/Not signed in\./, /Approve in your browser to finish signing in/)
    # The host installs the CLI itself; GROK_AUTO_UPDATE=false does not stop the update offer, this setting does.
    CONFIG = "[cli]\nauto_update = false\n"

    def settings(_method) = { "config.toml" => CONFIG }

    # Since 2026-12-07 the Cursor CLI's joint build serves `grok`, and its login first asks for a sign-in method.
    MENU = "Choose a sign-in method"
    CURSOR_URL = %r{Open this URL in a browser to sign in:\s*(https://cursor\.com/\S+)}

    def env = super.merge("XDG_CONFIG_HOME" => home)
    def url(text) = super || text[CURSOR_URL, 1]

    # The pane's history keeps every frame of the menu: only the last one counts.
    def reply(text)
      frame = text.split(MENU).last if text.include?(MENU)
      return if frame.nil? || frame.include?("✓")

      frame.match?(/▶\s*Sign in with Grok/) ? "Enter" : "Down"
    end

    def headless(prompt, model: nil) =
      [ "grok", "-p", prompt, "--output-format", "json", "--always-approve",
       *optional("--model", model) ]

    def limits?(method) = method == :device

    # grok quits when it is the pane's own command, so the TUI starts in the pane's shell.
    def readings =
      [ Reading.new(name: :usage, argv: %w[grok --disable-web-search], keys: [ [ "/usage", 0 ], [ "Enter", 6 ] ], start: 13) ]

    def limits(outputs, files: nil, zone: Time, **)
      login = login_json(files, "auth.json") || {}
      email = login.values.grep(Hash).first&.fetch("email", nil)
      usage = GrokProbe.parse(Harness.utf8(outputs[:usage]))
      return Limits.new(email: email, error: "The grok /usage panel showed no week.") unless usage

      weekly = usage[:weekly]
      week = Limits.window(weekly["used_pct"], reset_time(weekly["reset"], zone))
      Limits.new(email: email, plan: usage[:plan], windows: { "seven_day" => week })
    end

    private

    def code(text) = text[/Confirm this code in your browser:\s+([A-Z0-9]{4}-[A-Z0-9]{4,})/, 1]

    def error_in(text, exit_status)
      error = events(text).find { |e| e["type"] == "error" }
      return error["message"].to_s.gsub(/\s+/, " ").strip if error

      super
    end
  end

  # The TUI waits for the code with no limit; `-p` print mode gives up after 60 s with a new PKCE link each run, so it cannot sign in.
  class Agy < Adapter
    LABEL = "Antigravity"
    NAME = "agy"
    PASTES_CODE = true
    CMD = "agy"
    LOGINS = { google: true, api_key: true }.freeze
    HOME_ENV = "HOME"
    KEY_ENV = "GEMINI_API_KEY"
    CREDENTIAL_FILES = [ ".gemini/antigravity-cli/antigravity-oauth-token" ].freeze
    SETTINGS = ".gemini/antigravity-cli/settings.json"
    INSTALL = 'curl -fsSL https://antigravity.google/cli/install.sh | bash -s -- -d "$HOME/.local/bin"'
    LOGIN_ARGV = [ "agy" ].freeze
    LOGIN_ENV = {}.freeze
    MENU = "Select login method"
    RULE = /^\s*─{10,}\s*$/
    TUI_LINK = /Open the URL below[^\n]*\n/
    PRINT_URL = %r{^\s*(https://accounts\.google\.com/o/oauth2/\S+)}
    REFUSED = /^\s*Got an error: (.+?)\s*$/
    SIGNED_IN = /Choose your color scheme|Terms of Service & Data Use/
    EXPIRED = Regexp.union(/authentication failed or timed out/,
                           /Authentication required\. Please visit the URL to log in/,
                           /API key not valid|API_KEY_INVALID/,
                           /not logged into Antigravity|Run 'agy' to log in/)

    def env = { "HOME" => home, "AGY_CLI_DISABLE_AUTO_UPDATE" => "true" }

    def settings(method) = method == :api_key ? { SETTINGS => { "modelProvider" => "gemini" } } : {}

    def headless(prompt, model: nil) =
      [ "agy", "-p", prompt, "--output-format", "json",
       "--dangerously-skip-permissions", *optional("--model", model) ]

    # The effort is a suffix of the id (gemini-4-neon-high); --model takes the id without it.
    MODEL_LINE = /^([a-z0-9][\w.-]*?)(?:-(?:none|low|medium|high|xhigh|max))?\t/
    def readings =
      [ Reading.new(name: :quota, argv: AGY_CMD),
       Reading.new(name: :models, argv: %w[agy models]) ]

    def models(output)
      names = Harness.utf8(output).scan(MODEL_LINE).flatten.uniq
      names unless names.empty?
    end

    # /quota printed no pools for a key.
    def limits?(method) = method == :google

    # The Workspace domain (hd) is the org; a personal account has none, and the login names no plan.
    def limits(outputs, files: nil, **)
      login = login_json(files, CREDENTIAL_FILES.first)
      claims = CodexProbe.new(nil, nil).decode_jwt(login && login["id_token"])
      account = { email: claims["email"], org: claims["hd"] }
      pools = AntigravityProbe.parse(Harness.utf8(outputs[:quota]))
      return Limits.new(**account, error: "agy -p=/quota showed no quota.") unless pools

      Limits.new(**account, windows: pools.each_with_object({}) do |(pool, windows), all|
        windows.each do |w, v|
          all["#{pool}_#{WINDOW_NAMES.fetch(w)}"] = Limits.window(v["used_pct"], v["reset_at"])
        end
      end)
    end

    private

    # The TUI wraps the link between two rules (capture-pane -J cannot join it); print mode puts it on one line.
    def url(text) = text.match?(TUI_LINK) ? wrapped_url(text) : text[PRINT_URL, 1]

    def wrapped_url(text)
      body = text.split(TUI_LINK, 2)[1]
      start = body.lines.index { |l| l.match?(RULE) } or return
      parts = body.lines.drop(start + 1).take_while { |l| !l.match?(RULE) }
      # A link with no rule under it may run past the screen, and the lines after are the footer: no link, not a wrong one.
      return if start + 1 + parts.size >= body.lines.size

      link = parts.map(&:strip).join
      link.start_with?("https://") ? link : nil
    end

    def input?(text) = text.match?(/paste it below|paste the authorization code/i)
    def reply(text) = text.include?(MENU) && !input?(text) ? "Enter" : nil
    def done?(screen) = super || screen.text.match?(SIGNED_IN)

    def failure(screen)
      refused = screen.text[REFUSED, 1]
      return "The sign-in was refused (#{refused}). Start again for a new link." if refused

      errors = screen.text.scan(/^\s*error: (.+)$/i).flatten.map(&:strip).uniq
      errors.any? ? "The sign-in stopped: #{errors.join(' ')}" : super
    end

    def error_in(text, exit_status)
      result = events(text).find { |e| e.key?("status") }
      return result["error"].to_s if result && result["status"] == "ERROR"
      return if exit_status&.zero? && result

      super
    end
  end

  # A provider's key is read from its key_env and never written; a refused key ends with stopReason "error" and OpenAI's 401.
  class Omp < Adapter
    # An OpenAI-compatible server, signed in to with a key as the login `login`; `model` is omp's default role.
    Provider = Data.define(:login, :name, :base_url, :key_env, :model)

    LABEL = "Oh My Pi"
    NAME = "omp"
    CMD = "omp"
    LOGINS = { api_key: true }.freeze
    HOME_ENV = "PI_CODING_AGENT_DIR"
    KEY_ENV = "OPENAI_API_KEY"
    CREDENTIAL_FILES = [].freeze
    RELEASE = "https://github.com/can1357/oh-my-pi/releases/latest/download/omp-linux-x64".freeze
    INSTALL = 'mkdir -p "$HOME/.local/bin" && curl -fsSL -o "$HOME/.local/bin/omp" ' \
              "#{RELEASE} && chmod +x \"$HOME/.local/bin/omp\"".freeze
    LOGIN_ARGV = [].freeze
    LOGIN_ENV = {}.freeze
    URL = /(?!)/
    EXPIRED = Regexp.union(/Incorrect API key provided/, /invalid_api_key/)
    STOPPED = %w[error aborted].freeze

    def headless(prompt, model: nil) =
      [ "omp", "-p", "--mode", "json", "--no-title", "--no-tools", *optional("--model", model),
       prompt ]

    def initialize(provider: nil, **)
      super(**)
      @provider = provider
    end

    attr_reader :provider

    def logins = [ *super, *provider&.login ]
    def key_login?(method) = super || provider?(method)
    def key_env(method) = provider?(method) ? provider.key_env : KEY_ENV

    def settings(method)
      return {} unless provider?(method)

      models = "providers:\n  #{provider.name}:\n    baseUrl: #{provider.base_url.to_json}\n    " \
               "api: openai-completions\n    apiKey: #{provider.key_env}\n    " \
               "models:\n      - id: #{provider.model.to_json}\n"
      { "models.yml" => models,
        "config.yml" => "modelRoles:\n  default: #{"#{provider.name}/#{provider.model}".to_json}\n" }
    end

    private

    def provider?(method) = !provider.nil? && method.to_sym == provider.login

    def error_in(text, exit_status)
      reply = events(text).reverse.find do |e|
        e["type"] == "message_end" && e.dig("message", "role") == "assistant"
      end
      message = reply && reply["message"]
      stopped = message && STOPPED.include?(message["stopReason"])
      return message["errorMessage"].to_s if stopped
      return if exit_status&.zero? && reply

      super
    end
  end

  ADAPTERS = { "claude" => Claude, "codex" => Codex, "cursor" => Cursor, "grok" => Grok, "agy" => Agy, "omp" => Omp }.freeze
end
