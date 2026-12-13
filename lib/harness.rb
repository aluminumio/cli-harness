# frozen_string_literal: true

require "base64"
require "json"
require "open3"
require "rubygems/package"
require "shellwords"
require "stringio"
require "time"
require "zlib"

# What the fleet knows about each coding CLI: how it signs in and what its
# screens say, where its login lives, how to run it headless, and how to read
# a probe. Pure data-in / data-out: the adapters never run anything. A host
# runs commands through an executor, any object with
#
#   run(command, stdin: nil, deadline: 60) -> output String (raises Harness::Error)
#
# The desktop fleet uses LocalExecutor; Enable passes its SSH runner. Window
# drives a tmux sign-in window through the same executor.
#
# Secrets never go on a command line: a shared host shows every command line
# to `ps`. #env is public (config homes only); #secret_env holds the key and
# must reach the CLI through stdin into a 0600 file that the run sources.
module Harness
  class Error < StandardError; end

  ANSI = %r{\e\[[0-9;?]*[ -/]*[@-~]|\e\][^\a\e]*(?:\a|\e\\)|\e[()][0-9A-Za-z]}

  # tmux output under launchd arrives as US-ASCII bytes; scrub it before any
  # split or regex (README, "launchd hands an agent no locale").
  def self.utf8(text)
    text.to_s.dup.force_encoding(Encoding::UTF_8).scrub.gsub(ANSI, "")
  end

  def self.names
    ADAPTERS.keys
  end

  # The adapter for +name+ (claude, codex, cursor, grok, agy) on +home+, the
  # account's own config dir on the host that runs the CLI.
  def self.[](name, **)
    ADAPTERS.fetch(name.to_s) { raise(Error, "unknown CLI: #{name}") }.new(**)
  end

  # One capture of a sign-in window; exit_status is nil while the CLI runs.
  Screen = Data.define(:text, :exit_status) do
    def initialize(text:, exit_status: nil)
      super(text: Harness.utf8(text), exit_status: exit_status)
    end

    def inspect = "#<Screen #{text.bytesize} bytes exit=#{exit_status.inspect}>"
    def to_a = [ text, exit_status ]
    alias_method :to_s, :inspect
  end

  # What a sign-in screen says. url/code: what the Board opens and confirms.
  # input: the CLI waits for a pasted code. reply: a key to send now with no
  # one's input (agy's login menu). secret: a token the CLI printed. done: the
  # CLI finished; its login files should now be on disk (verify with a probe).
  # failure: why this sign-in cannot finish. lines: the last lines, secrets hidden.
  Sign = Data.define(:url, :code, :input, :reply, :secret, :done, :failure, :lines) do
    def initialize(url: nil, code: nil, input: false, reply: nil, secret: nil, done: false,
                   failure: nil, lines: [])
      super
    end

    def inspect
      "#<Sign url=#{!url.nil?} code=#{!code.nil?} input=#{input} " \
        "secret=#{secret ? '[hidden]' : 'nil'} done=#{done} failure=#{failure.inspect}>"
    end
    alias_method :to_s, :inspect
  end

  # What one headless probe run says about an account. expired: the login or
  # key is refused, sign in again. rate_limited: the account is out of quota
  # (until: when it resets, when the CLI says). error: the reason, redacted.
  Probe = Data.define(:ok, :error, :expired, :rate_limited, :until, :usage) do
    def initialize(ok:, error: nil, expired: false, rate_limited: false, until: nil, usage: nil) # rubocop:disable Naming/MethodParameterName
      super
    end
  end

  # The capacity probes' window names, as Limits keys them.
  WINDOW_NAMES = { "5h" => "five_hour", "weekly" => "seven_day" }.freeze

  # An account's plan limits and who it is, read from its CLI. windows maps a window
  # (five_hour, seven_day, month; a CLI with more than one pool prefixes its pool:
  # gemini_five_hour) to its used share, 0-1, and its reset in epoch seconds (nil when
  # the CLI shows none). email, org, plan: nil when the CLI does not say. org_id: the
  # organization's id, which a login can show without its name. error: why a reading gave
  # nothing, for the host to log; the limits it did read still count.
  Limits = Data.define(:windows, :email, :org, :plan, :org_id, :error) do
    def initialize(windows: {}, email: nil, org: nil, plan: nil, org_id: nil, error: nil) = super

    def self.window(used_pct, reset_at)
      { "utilization" => used_pct / 100.0, "resetsAt" => reset_at }
    end
  end

  # A command whose output shows an account's limits or who it is. Run headless, or,
  # with keys, as a TUI in a tmux pane: start it, wait +start+ seconds, then send each
  # step. A step is [text, seconds to wait after it]; text is a tmux key name
  # (Window::KEYS) or typed as it is.
  Reading = Data.define(:name, :argv, :keys, :start) do
    def initialize(name:, argv:, keys: nil, start: 12) = super

    def tui? = !keys.nil?
  end

  # A command to start: argv and its public environment.
  Launch = Data.define(:argv, :env) do
    # One shell word string: `env K=V ... argv`. Only public env belongs here.
    def shell
      Shellwords.join([ "env", *env.map { |key, value| "#{key}=#{value}" }, *argv ])
    end
  end

  # The shared shape of every adapter. Subclasses set the constants and
  # override the few methods whose CLI differs.
  class Adapter
    # A login method and whether it was confirmed against the real CLI.
    # Hosts offer only confirmed ones.
    LOGINS = {}.freeze
    # The logins whose secret is a key the Board pastes (no sign-in screen).
    KEY_LOGINS = %i[api_key].freeze
    PASTES_CODE = false
    # Output that means the login or key is gone for good (sign in again), not a
    # passing fault. Each adapter lists its own CLI's words (spec/fixtures/cli/login),
    # so a rate limit or a network error is never read as one.
    EXPIRED = /(?!)/
    TOKEN = /\b(?:sk-[\w-]{8,}|xai-[\w-]{8,}|key_[\w-]{8,}|AIza[\w-]{20,}|ya29\.[\w.-]+|
               eyJ[\w-]+\.[\w.-]+)/x
    RATE_LIMITED = Regexp.union(/usage limit|hit your limit|rate[ _-]?limit/i,
                                /\b429\b|too many requests|quota|exhausted/i)
    PROBE_PROMPT = "reply ok"
    # A reset stated as a span from now ("Resets in 96h47m57s"): seconds per unit.
    SPAN_SECONDS = { "h" => 3600, "m" => 60, "s" => 1 }.freeze

    attr_reader :home, :platform

    def initialize(home:, platform: RUBY_PLATFORM)
      @home = home
      @platform = platform
    end

    def name = self.class::NAME
    def label = self.class::LABEL

    # Whether the Board pastes a code from the browser back into the CLI;
    # otherwise the CLI finishes by itself once the browser confirms.
    def pastes_code? = self.class::PASTES_CODE
    def version = self.class::VERSION
    def logins = self.class::LOGINS.select { |_, confirmed| confirmed }.keys
    def key_login?(method) = self.class::KEY_LOGINS.include?(method.to_sym)

    # Public env that points the CLI at this account's home.
    def env = { self.class::HOME_ENV => home }

    # The env that carries a pasted key or token. Deliver through stdin.
    def secret_env(secret, method: :api_key)
      secret.to_s.empty? ? {} : { key_env(method) => secret.to_s }
    end

    def key_env(_method) = self.class::KEY_ENV

    # Files (relative to #home) that hold a device login: capture them after
    # sign-in, restore them before a run, and capture them again after it
    # (CLIs refresh tokens).
    def credential_files = self.class::CREDENTIAL_FILES

    # Settings to merge (never overwrite) into files under #home: a Hash is JSON,
    # a String is the file's text.
    def settings(_method) = {}

    # The command that starts a device sign-in in a tmux window.
    def login(method = :device)
      raise(Error, "#{name} has no #{method} sign-in") unless self.class::LOGINS.key?(method)

      Launch.new(argv: self.class::LOGIN_ARGV, env: env.merge(self.class::LOGIN_ENV))
    end

    # Read a sign-in screen. The CLI exiting 0 means its files are written.
    def read(screen)
      text = screen.text
      Sign.new(url: url(text), code: code(text), input: input?(text),
               reply: reply(text), done: done?(screen),
               failure: failure(screen), lines: last_lines(text))
    end

    def headless(prompt, model: nil)
      raise NotImplementedError
    end

    def probe_launch = Launch.new(argv: headless(PROBE_PROMPT), env: env.merge(probe_env))

    # Public env a probe run adds to #env.
    def probe_env = {}

    # A second sign-in, once, only to read who the account is (#readings after it), for a
    # login that cannot tell; nil when the CLI needs none. The host keeps the first login.
    def identify = nil

    # Read the identify sign-in's screen, as #read does a sign-in's.
    def read_identify(screen) = read(screen)

    # Classify a probe run from its output and exit status.
    def probe(output, exit_status, secrets: [])
      text = redact(Harness.utf8(output), *secrets)
      error = error_in(text, exit_status)
      return Probe.new(ok: true) unless error

      Probe.new(ok: false, error: error[0, 500], expired: expired?(error),
                rate_limited: error.match?(self.class::RATE_LIMITED), until: reset_at(error))
    end

    # The commands (Reading) a host runs beside the probe to read the account's limits
    # and who it is, in the account's home with its secret env.
    def readings = []

    # Whether the readings give limits for a login made with +method+. A host that has
    # stored windows for another login can still show them.
    def limits?(_method) = false

    # The account's Limits, from keywords: outputs ({ probe: the probe run's output,
    # <reading name> => its output }), files: (the gzipped tar of #credential_files, after
    # the run), http: (a callable (url, headers) -> body, for a CLI whose limits are at an
    # endpoint), zone: (parses a time a screen shows with no zone: Time, or
    # ActiveSupport's Time.zone).
    def limits(_outputs, **) = Limits.new

    # The models the login serves, from the output of its CLI's :models reading (one of
    # #readings), as names its --model takes; nil when the CLI lists none or has no list.
    def models(_output) = nil

    # Whether +text+ (a probe run, a usage screen, a task's output) says the
    # login or key is gone for good.
    def expired?(text) = Harness.utf8(text).match?(self.class::EXPIRED)

    # Hide +secrets+ and anything that looks like a token. Codex echoes a
    # rejected key into its error.
    def redact(text, *secrets)
      out = Harness.utf8(text)
      secrets.map(&:to_s).select { |s| s.length >= 6 }.each { |s| out = out.gsub(s, "[hidden]") }
      out.gsub(TOKEN, "[hidden]")
    end

    def install = self.class::INSTALL

    # Whether `<cmd> --version` output is the pinned version. A CLI whose
    # installer takes no version (not PINNED) only has to answer.
    def installed?(version_output)
      out = version_output.to_s.strip
      self.class::PINNED ? out.include?(version) : !out.empty?
    end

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

    # Why a probe run failed, or nil when it answered.
    def error_in(text, exit_status)
      return if exit_status&.zero? && !text.strip.empty?

      tail = text.lines.map(&:strip).reject(&:empty?).last(3).join(" ")
      return tail unless tail.empty?

      "The CLI exited with status #{exit_status.inspect} and printed nothing."
    end

    # "try again at 3:05 PM", "resets 2026-09-27T10:00:00Z", a span from now ("Resets in
    # 96h47m57s", agy's weekly quota), or nil.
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

    def span_seconds(span)
      span.scan(/(\d+)\s*([hms])/i).sum { |n, unit| n.to_i * SPAN_SECONDS[unit.downcase] }
    end

    def last_lines(text, count = 8)
      text.lines.map(&:rstrip).reject { |l| l.strip.empty? }.last(count).map { |l| redact(l) }
    end

    # Each line of +text+ that is a JSON object (headless CLIs print events).
    def events(text)
      text.lines.filter_map do |line|
        event = JSON.parse(line)
        event if event.is_a?(Hash)
      rescue JSON::ParserError
        nil
      end
    end

    def optional(flag, value) = value.nil? || value.to_s.empty? ? [] : [ flag, value.to_s ]

    # One login file's parsed JSON, or nil. +files+ is the gzipped tar of
    # #credential_files that a host captured, or a Hash of path => text.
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

    # A reset a screen shows with no year ("October 2, 10:38", "Oct 7"), in epoch
    # seconds: the next such time, so one that looks a day or more past is next year's.
    def reset_time(text, zone)
      time = zone.parse(text.to_s)&.to_time or return
      if time < Time.now - 86_400
        time = Time.new(time.year + 1, time.month, time.day, time.hour, time.min, time.sec,
                        time.utc_offset)
      end
      time.to_i
    rescue ArgumentError
      nil
    end
  end

  # A tmux sign-in window driven through an executor. The pane stays after the
  # CLI exits, so its last screen and exit status can still be read.
  class Window
    KEYS = %w[Enter Escape Up Down q].freeze

    attr_reader :name

    def initialize(executor, name)
      raise(Error, "bad window name: #{name.inspect}") unless name.to_s.match?(/\A[\w.-]{1,80}\z/)

      @executor = executor
      @name = name.to_s
    end

    # Start +launch+ in a detached session of its own. +dir+, when given, is
    # made 0700 first (the account's home for this sign-in).
    def start(launch, dir: nil, width: 500, height: 24)
      session = Shellwords.escape(@name)
      mkdir = dir ? "mkdir -m 700 #{Shellwords.escape(dir)} && " : ""
      size = "-x #{Integer(width)} -y #{Integer(height)}"
      command = Shellwords.escape(launch.shell)
      run("#{mkdir}tmux new-session -d -s #{session} #{size} #{command} " \
          "\\; set-option -t #{session} remain-on-exit on")
    end

    def read
      session = Shellwords.escape(@name)
      out = run("tmux display -p -t #{session} '\#{pane_dead}:\#{pane_dead_status}' && " \
                "tmux capture-pane -p -J -S - -t #{session}")
      state, text = Harness.utf8(out).split("\n", 2)
      dead = state.to_s.start_with?("1:")
      Screen.new(text: text.to_s, exit_status: dead ? state.split(":", 2).last.to_i : nil)
    end

    # Paste +text+ and press Enter. The text goes through stdin into a buffer
    # named for this window (a command line is readable with ps, and the
    # unnamed buffer is shared by every window).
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

    # End the window (an absent one is fine) and remove +dir+.
    def close(dir: nil)
      rm = dir ? "; rm -rf #{Shellwords.escape(dir)}" : ""
      run("tmux kill-session -t #{Shellwords.escape(@name)} 2>/dev/null#{rm}; true")
    end

    private

    def run(command, stdin: nil) = @executor.run(command, stdin: stdin, deadline: 60)
  end

  # Runs a shell command on this machine with a deadline on the whole call.
  # The command gets its own process group, so a deadline stops its children too.
  class LocalExecutor
    def initialize(env: {})
      @env = env
    end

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

    def read_file(path)
      File.read(path, encoding: "UTF-8")
    rescue StandardError
      nil
    end

    # limit_window_seconds -> weekly / 5h label.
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

    # An ISO-8601 time as epoch seconds, or nil.
    def reset_at(str)
      Time.parse(str).to_i
    rescue StandardError
      nil
    end

    # The claims of a JWT (Codex's id_token), or {} when it cannot be read.
    def decode_jwt(jwt)
      payload = jwt.to_s.split(".")[1].to_s
      payload += "=" * (-payload.length % 4)
      JSON.parse(Base64.urlsafe_decode64(payload))
    rescue StandardError
      {}
    end

    def ts_iso(str)
      Time.parse(str).localtime.strftime("%b %d %H:%M")
    rescue StandardError
      str
    end
  end

  # OpenAI Codex usage via the wham/usage endpoint: plan + used% + reset window for one
  # login. Harness::Codex#limits reads it, for an account home or a ~/.codex* seat.
  class CodexProbe
    include CapacityHelpers

    WHAM_URL = "https://chatgpt.com/backend-api/wham/usage"

    def initialize(home, http)
      @home = home
      @http = http
    end

    # The usage for one parsed auth.json, or nil when it holds no access token. Also read
    # by Harness::Codex#limits, which gets the login files from its host.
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
      headers = { "Authorization" => "Bearer #{access}",
                  "Content-Type" => "application/json",
                  "User-Agent" => "codex-cli" }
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

    def window_hash(win)
      { window: window_label(win["limit_window_seconds"]),
        used_pct: win["used_percent"],
        reset: win["reset_at"],
        reset_human: reset_human(win["reset_at"]) }
    end

    def account_id(id_token)
      decode_jwt(id_token).fetch("https://api.openai.com/auth", {})["chatgpt_account_id"].to_s
    end
  end

  # Antigravity pools from `agy -p=/quota`: one tab-separated row per pool and window.
  # Harness::Agy#limits reads it.
  module AntigravityProbe
    extend CapacityHelpers

    module_function

    # { 'gemini' => { 'weekly' => {...}, '5h' => {...} }, 'claude' => {...} }, or nil when
    # the output has not the week of both pools (a cold start gives part of them). agy
    # printed a five-hour row for each pool too on 2026-09-09, and only the weeks on
    # 2026-09-26 (spec/fixtures/cli/limits/agy_quota.txt).
    def parse(out)
      rows = {}
      out.to_s.each_line do |line|
        parts = line.split("\t").map(&:strip)
        next unless parts.size >= 4 && parts[2].include?("%")

        remaining = parse_pct(parts[2])
        next unless remaining

        (rows[parts[0]] ||= {})[window(parts[1])] =
          { "used_pct" => (100 - remaining).round(2), "reset_at" => reset_at(parts[3]) }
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

  # grok (xAI) account usage from the interactive `grok` TUI /usage panel. Unlike the
  # per-session `grok usage <id>` CLI (token/cost only), the panel reports the real
  # account WEEKLY limit: "Weekly limit (<plan>)" with a used%, plus a reset date.
  # Harness::Grok#limits reads it.
  module GrokProbe
    module_function

    # Pull "Weekly limit (<plan>) ... <n>% ... Resets: <date>" out of the panel.
    def parse(text)
      return nil if text.nil? || text.strip.empty?

      match = text.match(/Weekly limit\s*\(([^)]*)\).*?(\d+)\s*%/m)
      return nil unless match

      { plan: match[1].strip, weekly: { "used_pct" => match[2].to_i, "reset" => reset(text) } }
    end

    # Strip tmux box-drawing borders/padding the panel capture leaves on the line.
    def reset(text)
      (text[/Resets?:\s*(.+)/i, 1] || "").tr("│┃|╮╯", "").strip
    end
  end

  # cursor usage from the cursor-agent TUI's /usage "Usage" block. Harness::Cursor#limits
  # reads it.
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


    # The command that reads agy's quota (`agy -p=/quota`).
    AGY_CMD = [ "agy", "--print-timeout", "30s", "-p=/quota" ].freeze

  # Every screen and message below was captured from the CLI at its VERSION on
  # a Linux host with no sign-in (spec/fixtures/cli). EXPIRED lists what each
  # headless run said with no login, a garbage or stale login file, and a made-up
  # key (spec/fixtures/cli/login). A new version needs them checked again.
  # PINNED: the installer can install exactly VERSION.

  # Claude Code. `claude setup-token` prints a sign-in link, waits for the code
  # from the browser, and prints a long-lived token; runs read it from
  # CLAUDE_CODE_OAUTH_TOKEN before any credentials file in CLAUDE_CONFIG_DIR.
  class Claude < Adapter
    LABEL = "Claude Code"
    NAME = "claude"
    PASTES_CODE = true
    CMD = "claude"
    VERSION = "2.1.282"
    PINNED = true
    LOGINS = { device: true, token: true, api_key: true }.freeze
    HOME_ENV = "CLAUDE_CONFIG_DIR"
    KEY_ENV = "ANTHROPIC_API_KEY"
    TOKEN_ENV = "CLAUDE_CODE_OAUTH_TOKEN"
    CREDENTIAL_FILES = [ ".credentials.json" ].freeze
    INSTALL = "curl -fsSL https://claude.ai/install.sh | bash -s -- #{VERSION}".freeze
    LOGIN_ARGV = %w[claude setup-token].freeze
    LOGIN_ENV = { "TERM" => "xterm-256color" }.freeze

    # `claude setup-token` at VERSION, as a 500-column tmux pane shows it (capture-pane -p -J).
    # A narrower pane gets the link broken at its edge by the TUI itself, which -J cannot
    # join, so the lines that follow it up to the blank line are part of it.
    URL = %r{^\s*(https://\S+/oauth/authorize\?\S+(?:\n\S+)*)}
    PROMPT = "Paste code here if prompted >"
    DONE = "Long-lived authentication token created successfully!"
    # The token is broken at the pane edge the same way: the lines that follow it and hold
    # only token characters, indented or not, are part of it.
    TOKEN = /^[ \t]*(sk-ant-oat[\w-]+(?:\n[ \t]*[\w-]+)*)[ \t]*$/
    ERROR = /OAuth error: .*\S/
    # No login, a garbage or stale credentials file, a refused setup-token or key
    # (spec/fixtures/cli/login). "Failed to authenticate" leads every refusal.
    EXPIRED = Regexp.union("Not logged in · Please run /login", /Failed to authenticate/,
                           /OAuth (?:access )?token (?:is invalid|has expired|has been revoked)/i,
                           /OAuth session expired/, /API key is invalid/, /authentication_error/)

    # The SDK's debug log shows the response headers of the probe's own call, among them
    # the organization that answered: the one fact about its account a setup-token (inference
    # scope only) has. Its blocks run from "[log_<id>] ..." to a closing "}" line.
    PROBE_ENV = { "ANTHROPIC_LOG" => "debug" }.freeze
    ORG_HEADER = /"anthropic-organization-id":\s*"(\h{8}-\h{4}-\h{4}-\h{4}-\h{12})"/
    DEBUG_BLOCK = /^\[log_\h+\] .*?^\}\n?/m
    # `claude auth login` at VERSION prints the link after "visit:" on one line.
    IDENTIFY_ARGV = %w[claude auth login --claudeai].freeze
    VISIT_URL = %r{visit:\s*(https://\S+/oauth/authorize\?\S+)}

    def key_env(method) = method == :api_key ? KEY_ENV : TOKEN_ENV
    def probe_env = PROBE_ENV

    # The full sign-in, whose auth status names the account, the organization and the plan.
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

    def headless(prompt, model: nil)
      [ "claude", "-p", prompt, "--output-format", "json", *optional("--model", model) ]
    end

    # stream-json carries the rate_limit_event with the plan's windows; json has only the result.
    def probe_launch
      argv = [ "claude", "-p", PROBE_PROMPT, "--output-format", "stream-json", "--verbose" ]
      Launch.new(argv: argv, env: env.merge(probe_env))
    end

    def limits?(_method) = true

    # The CLI's own account for the login: email, orgName and subscriptionType. A
    # setup-token login reports none of them.
    def readings = [ Reading.new(name: :auth, argv: %w[claude auth status --json]) ]

    def limits(outputs, **)
      stream = event(outputs[:probe], "rate_limit_event")
      windows = stream&.dig("rate_limit_info", "unifiedWindows")
      windows = (windows || {}).transform_values { |w| w.slice("utilization", "resetsAt") }
      org_id = Harness.utf8(outputs[:probe])[ORG_HEADER, 1]
      auth = JSON.parse(Harness.utf8(outputs[:auth])[/\{.*\}/m].to_s)
      Limits.new(windows: windows, email: auth["email"], org: auth["orgName"],
                 plan: auth["subscriptionType"], org_id: auth["orgId"] || org_id)
    rescue JSON::ParserError
      Limits.new(windows: windows, org_id: org_id, error: "claude auth status printed no JSON.")
    end

    # The CLI answers with a result event (the last line of stream-json, or json's one
    # object) whose is_error says how the call went.
    def probe(output, _exit_status, secrets: [])
      text = redact(Harness.utf8(output), *secrets)
      result = event(text, "result") || events(text.tr("\n", " ")).first
      unless result && [ true, false ].include?(result["is_error"])
        return no_result(text.gsub(DEBUG_BLOCK, ""))
      end
      return Probe.new(ok: true, usage: result["modelUsage"]) unless result["is_error"]

      error = result["result"].to_s[0, 500]
      Probe.new(ok: false, error: error, expired: expired?(error),
                rate_limited: error.match?(RATE_LIMITED), until: reset_at(error),
                usage: result["modelUsage"])
    end

    private

    # The last event of +type+ in stream-json, or nil.
    def event(text, type) = events(Harness.utf8(text)).reverse.find { |e| e["type"] == type }

    # With no result, what the CLI printed besides its events is the reason.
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

    # The last lines, with tokens and the pasted code hidden, to show why it stopped.
    def last_lines(text, count = 8)
      shown = text.gsub(TOKEN) { _1.sub(/sk-ant-.*/m, "[token hidden]") }
      shown.lines.map(&:rstrip).reject { |line| line.strip.empty? }.last(count).map do |line|
        line.gsub(/sk-ant-\S+/, "[token hidden]")
            .sub(/(#{Regexp.escape(PROMPT)}).+/, '\1 [code hidden]')
      end
    end
  end

  # OpenAI Codex. `codex login --device-auth` prints a link and a one-time code
  # and exits once the Board confirms; the login is $CODEX_HOME/auth.json. An
  # API key needs no file: `codex exec` reads CODEX_API_KEY. CODEX_HOME must
  # exist; under /tmp the CLI only warns that it will not make helper links.
  class Codex < Adapter
    LABEL = "Codex"
    NAME = "codex"
    CMD = "codex"
    VERSION = "0.157.0"
    PINNED = true
    LOGINS = { device: true, api_key: true }.freeze
    HOME_ENV = "CODEX_HOME"
    KEY_ENV = "CODEX_API_KEY"
    CREDENTIAL_FILES = [ "auth.json" ].freeze
    RELEASE = "https://github.com/openai/codex/releases/download/rust-v#{VERSION}/" \
              "codex-x86_64-unknown-linux-musl.tar.gz".freeze
    INSTALL = '(mkdir -p "$HOME/.local/bin" && cd "$HOME/.local/bin" && ' \
              "curl -fsSL #{RELEASE} | tar xz && mv codex-x86_64-unknown-linux-musl codex)".freeze
    LOGIN_ARGV = %w[codex login --device-auth].freeze
    LOGIN_ENV = {}.freeze
    URL = %r{(https://auth\.openai\.com/codex/device\S*)}
    # No login or a garbage auth.json (no bearer), a stale one (the refresh is
    # refused), a refused key, and wham/usage with a token it cannot read.
    EXPIRED = Regexp.union(/401 Unauthorized/, /unauthorized \(401\)/, /invalid_api_key/,
                           /could not be refreshed|invalid_refresh_token/, /try signing in again/)

    # The flags from config/coders.yml, plus --json so a run can be read.
    def headless(prompt, model: nil)
      [ "codex", "exec", "--skip-git-repo-check", "--dangerously-bypass-approvals-and-sandbox",
       "--json", *optional("-m", model), prompt ]
    end

    # A key login has no login files to ask the endpoint with.
    def limits?(method) = method == :device

    # The wham/usage endpoint's windows and plan (CodexProbe), asked with the device
    # login the run refreshed; the account from its id_token. A key login has no files
    # and reads nothing.
    def limits(_outputs, files: nil, http: nil, **)
      auth = login_json(files, "auth.json") or return Limits.new
      account = account(auth)
      seat = CodexProbe.new(nil, http).seat_from("codex", auth)
      error = seat ? seat[:error] : "auth.json has no access token."
      return Limits.new(**account, error: error) if error

      plan = seat[:plan].to_s.empty? ? account[:plan] : seat[:plan]
      Limits.new(**account, email: account[:email] || seat[:email], windows: windows(seat),
                            plan: plan)
    end

    private

    def code(text) = text[/one-time code[^\n]*\n\s*([A-Z0-9]{4}-[A-Z0-9]{4,6})\s*$/, 1]

    # The email, the default organization and the plan in the login's id_token.
    def account(auth)
      claims = CodexProbe.new(nil, nil).decode_jwt(auth.dig("tokens", "id_token"))
      openai = claims.fetch("https://api.openai.com/auth", {})
      org = Array(openai["organizations"]).find { |o| o["is_default"] }
      { email: claims["email"], org: org && org["title"], plan: openai["chatgpt_plan_type"] }
    end

    # The plan's primary and secondary windows, and the additional limits (each for one
    # model, such as Spark) in the extra pool; the first of each name counts.
    def windows(seat)
      all = [ { window: seat[:window], used_pct: seat[:weekly_used_pct], reset: seat[:reset] },
             *seat[:extra_windows] ]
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

  # Cursor. `cursor-agent login` (NO_OPEN_BROWSER=1) prints a link and waits
  # for the browser; there is no code to paste. Linux keeps the login in
  # $XDG_CONFIG_HOME/cursor/auth.json; macOS keeps it in the keychain unless
  # AGENT_CLI_CREDENTIAL_STORE=file, then in ~/.cursor/auth.json (read from the
  # CLI's own source). A key is CURSOR_API_KEY. The installer takes no version.
  class Cursor < Adapter
    LABEL = "Cursor"
    NAME = "cursor"
    CMD = "cursor-agent"
    VERSION = "2026.09.26-dd393fe"
    PINNED = false
    LOGINS = { device: true, api_key: true }.freeze
    KEY_ENV = "CURSOR_API_KEY"
    INSTALL = "curl -fsSL https://cursor.com/install | bash"
    LOGIN_ARGV = %w[cursor-agent login].freeze
    LOGIN_ENV = { "NO_OPEN_BROWSER" => "1" }.freeze
    URL = %r{navigate to this link:\s*(https://\S+)}
    # No login or a garbage auth.json, and a refused key.
    EXPIRED = Regexp.union(/Authentication required\. Please run 'agent login'/,
                           /provided API key is invalid/)

    def env
      return { "XDG_CONFIG_HOME" => home } unless darwin?

      { "HOME" => home, "AGENT_CLI_CREDENTIAL_STORE" => "file" }
    end

    def credential_files = [ darwin? ? ".cursor/auth.json" : "cursor/auth.json" ]

    def limits?(method) = method == :device

    # `about` names the account and tier. /usage is only in the TUI. --trust skips its
    # question about the directory: a key that answers it would be typed into the prompt
    # once the probe's own --trust has trusted it. Typed, /usage opens its menu and a
    # second Enter runs it.
    def readings
      [ Reading.new(name: :about, argv: %w[cursor-agent about]),
       Reading.new(name: :usage, argv: %w[cursor-agent --trust],
                   keys: [ [ "/usage", 2 ], [ "Enter", 2 ], [ "Enter", 9 ] ]) ]
    end

    # The month's included share from /usage (CursorProbe), which resets on a date.
    def limits(outputs, zone: Time, **)
      about = Harness.utf8(outputs[:about])
      account = { email: about[/^User Email\s+(\S+)/, 1],
                  plan: about[/^Subscription Tier\s+(.+?)\s*$/, 1] }
      usage = CursorProbe.parse(Harness.utf8(outputs[:usage]))
      unless usage&.dig(:included_pct)
        return Limits.new(**account, error: "The cursor-agent /usage screen showed no usage.")
      end

      reset = reset_time(usage[:reset], zone)
      Limits.new(**account, plan: account[:plan] || usage[:plan], windows: month(usage, reset))
    end

    # The included share, its Auto and API parts, and the on-demand budget spent, each for
    # the month.
    def month(usage, reset)
      limit = usage[:on_demand_limit].to_f
      spend = usage[:on_demand_used].to_f * 100 / limit if limit.positive?
      shares = { "month" => usage[:included_pct], "auto_month" => usage[:auto_pct],
                 "api_month" => usage[:api_pct], "on_demand_month" => spend }
      shares.compact.transform_values { |pct| Limits.window(pct, reset) }
    end

    def headless(prompt, model: nil)
      [ "cursor-agent", "-p", "--output-format", "json", "--force", "--trust",
       *optional("--model", model), prompt ]
    end

    private

    def darwin? = platform.include?("darwin")

    def error_in(text, exit_status)
      result = events(text).last
      return result["result"].to_s if result && result["is_error"] == true
      return if exit_status&.zero? && result

      super
    end
  end

  # Grok (xAI). `grok login --device-auth` prints a link with the user code and
  # waits; the login is $GROK_HOME/auth.json, and it expires after 7 days, so
  # capture it again after every run. XAI_API_KEY is documented, but a made-up
  # key still printed "Not signed in", so the key login is not confirmed.
  class Grok < Adapter
    LABEL = "Grok"
    NAME = "grok"
    CMD = "grok"
    VERSION = "1.0.41"
    PINNED = false
    LOGINS = { device: true, api_key: false }.freeze
    HOME_ENV = "GROK_HOME"
    KEY_ENV = "XAI_API_KEY"
    CREDENTIAL_FILES = [ "auth.json" ].freeze
    # The installer puts the binary in ~/.grok/bin; link it where the others are.
    INSTALL = 'curl -fsSL https://x.ai/cli/install.sh | bash && mkdir -p "$HOME/.local/bin" && ' \
              'ln -sf "$HOME/.grok/bin/grok" "$HOME/.local/bin/grok"'
    LOGIN_ARGV = %w[grok login --device-auth].freeze
    LOGIN_ENV = {}.freeze
    URL = %r{(https://accounts\.x\.ai/oauth2/device\S*)}
    # No login, a garbage auth.json or a made-up key all say "Not signed in."; with
    # no login the TUI (its /usage panel) starts a device sign-in instead.
    EXPIRED = Regexp.union(/Not signed in\./, /Approve in your browser to finish signing in/)
    # Grok checks for updates in every run and offers them ("Update: v1.0.41 available,
    # press ctrl+u to restart"); its updater runs the installer. The host installs the
    # CLI itself, so a run must not. On the runner, 1.0.40 signed in: with cli.auto_update
    # false in $GROK_HOME/config.toml the offer is gone; GROK_AUTO_UPDATE=false leaves it.
    CONFIG = "[cli]\nauto_update = false\n"

    # $GROK_HOME is the config dir (~/.grok by default), so config.toml is at its top.
    def settings(_method) = { "config.toml" => CONFIG }

    # Since 2026-12-07 the Cursor CLI installs a joint build ("grok 2.0.13 ... [unified]") that
    # also serves `grok`. Its login first asks for a sign-in method, and "Sign in with Grok" goes
    # through cursor.com, not the x.ai device page. The login is still auth.json in $GROK_HOME;
    # with XDG_CONFIG_HOME at the account's home too, the sign-in wrote nothing outside it.
    MENU = "Choose a sign-in method"
    CURSOR_URL = %r{Open this URL in a browser to sign in:\s*(https://cursor\.com/\S+)}

    def env = super.merge("XDG_CONFIG_HOME" => home)
    def url(text) = super || text[CURSOR_URL, 1]

    # The screen keeps every frame of the menu (the pane's history): only the last one counts.
    # Down to "Sign in with Grok", then Enter; nothing once it is chosen (✓).
    def reply(text)
      frame = text.split(MENU).last if text.include?(MENU)
      return if frame.nil? || frame.include?("✓")

      frame.match?(/▶\s*Sign in with Grok/) ? "Enter" : "Down"
    end

    def headless(prompt, model: nil)
      [ "grok", "-p", prompt, "--output-format", "json", "--always-approve",
       *optional("--model", model) ]
    end

    def limits?(method) = method == :device

    # The week is only on the TUI's /usage panel. The TUI starts in the pane's shell:
    # grok quits when it is the pane's own command.
    def readings
      [ Reading.new(name: :usage, argv: %w[grok --disable-web-search],
                   keys: [ [ "/usage", 0 ], [ "Enter", 6 ] ], start: 13) ]
    end

    # The week and plan from /usage (GrokProbe); the email from the login file.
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

  # Antigravity. It has no login/auth subcommand (checked against `agy --help`).
  # The Google login is the TUI (captured at VERSION on Linux, spec/fixtures/cli/login):
  # `agy` shows a menu ("1. Google OAuth", "2. Use a Google Cloud project"); Enter
  # picks Google, and the TUI draws a consent link (redirect_uri
  # https://antigravity.google/oauth-callback) across lines between two rules, then
  # waits for the code the browser shows, with no time limit (still waiting after
  # 130 s). A wrong code shows "Got an error: token exchange failed: ..." and the TUI
  # stays open. Signed in, it goes on to its first-run screens (color scheme, terms).
  # `-p` print mode prints the same link on ONE line but gives up after 60 s, and a
  # new run makes a new link (PKCE), so it is not the sign-in; #url reads both.
  #
  # Where the login lands: the file CREDENTIAL_FILES under HOME (JSON: auth_method,
  # id_token, token). Checked on Ubuntu 24.04 with a real Google sign-in: agy wrote it
  # when the code was pasted, before the first-run screens, and never used the
  # keyring it links (zalando/go-keyring). That file alone, in a new HOME with no
  # D-Bus, answered `agy -p`.
  #
  # HEADLESS without a browser: set AGY_ADC_AUTH=1 and give agy Application
  # Default Credentials -- a service-account key in GOOGLE_APPLICATION_CREDENTIALS,
  # or ~/.config/gcloud/application_default_credentials.json from
  # `gcloud auth application-default login --no-launch-browser`. Verified: the
  # flag routes agy to ADC (with no credentials it fails fast, "Run 'agy' to log
  # in", instead of printing the OAuth link), and its changelog documents
  # service-account sign-in. It needs a Google Cloud project / Agent Platform
  # account, so it is not wired as a menu login here. A key is GEMINI_API_KEY and
  # works only with "modelProvider": "gemini".
  class Agy < Adapter
    LABEL = "Antigravity"
    NAME = "agy"
    PASTES_CODE = true
    CMD = "agy"
    VERSION = "1.2.11"
    PINNED = false
    LOGINS = { google: true, api_key: true }.freeze
    HOME_ENV = "HOME"
    KEY_ENV = "GEMINI_API_KEY"
    CREDENTIAL_FILES = [ ".gemini/antigravity-cli/antigravity-oauth-token" ].freeze
    SETTINGS = ".gemini/antigravity-cli/settings.json"
    INSTALL = "curl -fsSL https://antigravity.google/cli/install.sh | " \
              'bash -s -- -d "$HOME/.local/bin"'
    LOGIN_ARGV = [ "agy" ].freeze
    LOGIN_ENV = {}.freeze
    MENU = "Select login method"
    RULE = /^\s*─{10,}\s*$/
    TUI_LINK = /Open the URL below[^\n]*\n/
    PRINT_URL = %r{^\s*(https://accounts\.google\.com/o/oauth2/\S+)}
    REFUSED = /^\s*Got an error: (.+?)\s*$/
    SIGNED_IN = /Choose your color scheme|Terms of Service & Data Use/
    # With no login (or a garbage config.json) print mode prints the link, waits 60 s
    # and says "authentication failed or timed out"; a refused key; and ADC.
    EXPIRED = Regexp.union(/authentication failed or timed out/,
                           /Authentication required\. Please visit the URL to log in/,
                           /API key not valid|API_KEY_INVALID/,
                           /not logged into Antigravity|Run 'agy' to log in/)

    def env = { "HOME" => home, "AGY_CLI_DISABLE_AUTO_UPDATE" => "true" }

    def settings(method)
      method == :api_key ? { SETTINGS => { "modelProvider" => "gemini" } } : {}
    end

    def headless(prompt, model: nil)
      [ "agy", "-p", prompt, "--output-format", "json",
       "--dangerously-skip-permissions", *optional("--model", model) ]
    end

    # `agy models` prints one served model a line, `id<TAB>label`, the effort a suffix of
    # the id (gemini-4-neon-high); --model takes the id with no suffix (1.5.30).
    MODEL_LINE = /^([a-z0-9][\w.-]*?)(?:-(?:none|low|medium|high|xhigh|max))?\t/
    def readings
      [ Reading.new(name: :quota, argv: AGY_CMD),
       Reading.new(name: :models, argv: %w[agy models]) ]
    end

    def models(output)
      names = Harness.utf8(output).scan(MODEL_LINE).flatten.uniq
      names unless names.empty?
    end

    # /quota gives a Google login's pools; it printed none for a key.
    def limits?(method) = method == :google

    # Each pool's windows from `agy -p=/quota` (AntigravityProbe), keyed by pool, and the
    # account in the Google login's id_token: its email, and its Workspace domain (hd,
    # which a personal account has not) as the org. The login names no plan.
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

    # The TUI wraps the link between two rules (capture-pane -J cannot join it);
    # `-p` print mode puts it on one line. The TUI's screen is read as the TUI's only.
    def url(text) = text.match?(TUI_LINK) ? wrapped_url(text) : text[PRINT_URL, 1]

    def wrapped_url(text)
      body = text.split(TUI_LINK, 2)[1]
      start = body.lines.index { |l| l.match?(RULE) } or return
      parts = body.lines.drop(start + 1).take_while { |l| !l.match?(RULE) }
      # With no rule under it the link may go on past the screen (a short pane scrolls),
      # and the lines after it are the TUI's footer: no link then, not a wrong one.
      return if start + 1 + parts.size >= body.lines.size

      link = parts.map(&:strip).join
      link.start_with?("https://") ? link : nil
    end

    def input?(text) = text.match?(/paste it below|paste the authorization code/i)
    def reply(text) = text.include?(MENU) && !input?(text) ? "Enter" : nil
    def done?(screen) = super || screen.text.match?(SIGNED_IN)

    # The TUI's refusal, or every "error:" line print mode left before it exited.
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

  # Oh My Pi (omp), on an OpenAI API key (OPENAI_API_KEY) or an ai& key (aiand): ai& serves
  # open-weight models (Kimi, GLM, DeepSeek) on the OpenAI protocol. An ai& login is omp's
  # models.yml with one provider, "enable", at ai&'s address (its ProviderConfig entry), its key read from ENBL_OMP_API_KEY
  # (never written), and that provider's AIAND_MODEL as the default; enbl asks a run's own
  # model as enable/<id>. It has no device login. PI_CODING_AGENT_DIR is its agent dir
  # (settings and sessions). omp prints JSON events with --mode json; a refused key ends
  # the last reply with stopReason "error" and OpenAI's 401
  # (spec/fixtures/cli/login/omp_bad_key.jsonl, from omp 18.22.0). The probe runs with no tools.
  class Omp < Adapter
    LABEL = "Oh My Pi"
    NAME = "omp"
    CMD = "omp"
    VERSION = "18.22.0"
    PINNED = true
    LOGINS = { api_key: true, aiand: true }.freeze
    KEY_LOGINS = %i[api_key aiand].freeze
    HOME_ENV = "PI_CODING_AGENT_DIR"
    KEY_ENV = "OPENAI_API_KEY"
    AIAND_KEY_ENV = "ENBL_OMP_API_KEY"
    # Answered "OK" through omp 19.4.9 on 8 Dec 2026.
    AIAND_MODEL = "moonshotai/kimi-k3.1-pro"
    CREDENTIAL_FILES = [].freeze
    RELEASE = "https://github.com/can1357/oh-my-pi/releases/download/v#{VERSION}/omp-linux-x64".freeze
    INSTALL = 'mkdir -p "$HOME/.local/bin" && curl -fsSL -o "$HOME/.local/bin/omp" ' \
              "#{RELEASE} && chmod +x \"$HOME/.local/bin/omp\"".freeze
    LOGIN_ARGV = [].freeze
    LOGIN_ENV = {}.freeze
    URL = /(?!)/
    EXPIRED = Regexp.union(/Incorrect API key provided/, /invalid_api_key/)
    # The stopReason of a reply that ended the run without an answer.
    STOPPED = %w[error aborted].freeze

    def headless(prompt, model: nil)
      [ "omp", "-p", "--mode", "json", "--no-title", "--no-tools", *optional("--model", model),
       prompt ]
    end

    def key_env(method) = method.to_sym == :aiand ? AIAND_KEY_ENV : KEY_ENV

    # An ai& key also names where omp finds the server (enbl writes the run's models.yml).
    def secret_env(secret, method: :api_key)
      env = super
      env.empty? || method.to_sym != :aiand ? env : env.merge("ENBL_OMP_BASE_URL" => ProviderConfig.api_base(:aiand))
    end

    def settings(method)
      return {} unless method.to_sym == :aiand

      models = "providers:\n  enable:\n    baseUrl: #{ProviderConfig.api_base(:aiand).to_json}\n    " \
               "api: openai-completions\n    apiKey: #{AIAND_KEY_ENV}\n    " \
               "models:\n      - id: #{AIAND_MODEL.to_json}\n"
      { "models.yml" => models,
        "config.yml" => "modelRoles:\n  default: #{"enable/#{AIAND_MODEL}".to_json}\n" }
    end

    private

    # The last reply's error when it stopped on one; a run that replied and exited 0 is ok.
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

  ADAPTERS = { "claude" => Claude, "codex" => Codex, "cursor" => Cursor, "grok" => Grok,
               "agy" => Agy, "omp" => Omp }.freeze
end
