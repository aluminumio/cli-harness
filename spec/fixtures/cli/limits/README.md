Plan-limit and account screens, captured on the Linux runner on 2026-09-26 with
signed-in accounts (emails and ids replaced):

- `claude_stream.jsonl`: `claude -p 'reply ok' --output-format stream-json --verbose`
  at 2.1.283, its rate_limit_event and result lines, after a line that is not JSON.
- `claude_auth_status*.json`: `claude auth status --json`, a claude.ai login and a
  setup-token login (the shape from the CLI at 2.1.283; values replaced).
- `cursor_about.txt`, `cursor_team.txt`: `cursor-agent about` and `team`.
- `cursor_usage.txt`: the cursor-agent TUI after `a` (trust the workspace), `/usage`,
  Enter, Enter. `cursor-agent --trust` shows the same Usage block with no trust
  question (checked on the runner after a probe, 2026-09-26).
- `grok_usage.txt`: the grok TUI after `/usage`, Enter.
- `agy_quota.txt`: `agy --print-timeout 30s -p=/quota` on a Google login, as the probe
  read it in production on 2026-09-26: only the weekly rows. The capacity spec's four
  rows, with the five-hour windows, are agy's output of 2026-09-09.
- `claude_auth_login.txt`: `claude auth login --claudeai` at 2.1.283 in an empty config
  dir, before sign-in (state and code_challenge replaced).
- `claude_debug_response.txt`: one `ANTHROPIC_LOG=debug` block from a probe, the
  response headers of its call to /v1/messages (ids replaced). The same header came from
  a setup-token login on the runner.
- `agy_models.txt`: `agy models` at 1.5.30 on a Google login, 2026-12-13: the models it serves,
  `id<TAB>label`, the effort a suffix of the id.
