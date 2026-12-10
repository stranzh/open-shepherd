# Open-Shepherd Agent Hook Audit & Wazuh Architecture (`schema_version` 1.1.0)

## 1. Event Schema (`~/.open-shepherd/events.jsonl`)

Every invocation of `agent-hooks/shepherd-hook.mjs` appends a single-line JSON object to `OPEN_SHEPHERD_LOG` (default `~/.open-shepherd/events.jsonl`, directory `0700`, file `0600`).

### Standard Tool / Lifecycle Event

```json
{
  "timestamp": "2026-11-27T10:00:00.000Z",
  "source": "agent-hook",
  "event_type": "PreToolUse",
  "severity": "info",
  "schema_version": "1.1.0",
  "hook_version": "1.1.0",
  "node_version": "v22.22.1",
  "host": "workstation-01",
  "os_user": "alice",
  "policy_mode": "enforce",
  "seq": 42,
  "prev_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "details": {
    "tool_name": "Bash",
    "tool_input": { "command": "curl -H \"Authorization: Bearer [REDACTED]\" https://api.example.com" },
    "command_len": 89,
    "command_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "input_truncated": false,
    "session_id": "sess-123",
    "cwd": "/home/alice/projects/app",
    "decision": "allow",
    "reason": null
  }
}
```

### `HookError` Event (Malformed stdin / Internal Failure)

When `stdin` cannot be parsed as JSON or an internal error occurs, `shepherd-hook.mjs` logs a `HookError` event best-effort and exits `0` (fail-open so the AI agent is not broken). If the log file itself is unwritable, a diagnostic line is written to `stderr`.

- `event_type`: `"HookError"`
- `severity`: `"warn"` (or `"high"` if an oversized-input pattern matched)
- `details.error_type`: `"stdin_parse_error"` | `"stdin_stream_error"` | `"internal_hook_error"`
- `details.error_message`: Error string
- `details.intended_event_type`: Event type from `argv[2]` or regex fallback
- `details.raw_stdin_preview`: Up to 500 characters of secret-redacted `stdin`

---

## 2. Field Trust Matrix

| Field                                                                      | Trust Class                      | Guidance for SIEM / Wazuh Rules                                                                                                                                                      |
| :------------------------------------------------------------------------- | :------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `timestamp`                                                                | **Trusted** (host clock)         | Safe for ordering, correlation, and heartbeat windows.                                                                                                                               |
| `source`, `event_type`, `host`, `os_user`                                  | **Trusted** (hook envelope)      | Safe for routing (`source == "agent-hook"`), heartbeat (`SessionStart`), and error monitoring (`HookError`).                                                                         |
| `details.tool_name`                                                        | **Trusted** (agent-supplied)     | Safe for scoping tool types (`Bash`, `Read`, `Write`, `Edit`, `WebFetch`).                                                                                                           |
| `details.tool_input.*`                                                     | **Trusted** (raw, redacted)      | **Primary detection surface.** Truncated at 4096 chars per string field; secrets masked with `[REDACTED]` while preserving detection tokens (`.ssh`, `.env`, paths, domains, flags). |
| `details.command_sha256`, `details.command_len`, `details.input_truncated` | **Trusted** (integrity metadata) | `command_sha256` and `command_len` are computed from the **original unredacted, untruncated** `command`/`CommandLine` before masking or slicing.                                     |
| `seq`, `prev_sha256`                                                       | **Tamper-Evident**               | Monotonic sequence (`1..N`) and SHA-256 of the preceding JSONL line. Gaps or hash mismatches indicate log deletion, truncation, or out-of-band editing.                              |
| `severity`, `details.decision`, `details.reason`                           | **Advisory Only**                | **DO NOT use for SIEM threat detection.** Hook local policy (`evaluatePolicy`) misses several bypasses (e.g. `rm -fr /`, `curl \| sudo bash`, `cat .env` via Bash).                  |

---

## 3. Secret Redaction Policy

Before writing `details.tool_input` (or `raw_stdin_preview`) to `events.jsonl`, `redactSecrets()` masks:

- PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
- `Authorization` headers (`Bearer`, `Basic`, `Token`, `Digest`) and standalone `Bearer <token>`
- GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`)
- AWS Access Key IDs (`AKIA...`, `ASIA...`)
- HTTP(S) URL userinfo passwords (`https://user:pass@host`)
- Long secret flags (`--password`, `--passwd`, `--pass`, `--token`, `--api-key`, `--apikey`, `--secret`, `--client-secret`)
- Attached `-p<secret>` for `mysql`/`mysqldump`/`mariadb`/`sshpass`/`7z`, and space-separated `-p <secret>` excluding path/port/process tools (`mkdir`, `cp`, `ssh`, `nc`, `node`, etc.) and paths/ports/domains
- `key=value` assignments (`password=`, `token=`, `secret=`, `api_key=`, etc.)

Detection-critical substrings (`.ssh/id_rsa`, `.env`, `ngrok.io`, `169.254.169.254`, `powershell -ep bypass -ec ...`, `rm -fr /`) are preserved intact.

---

## 4. Wazuh Collection & Storage Decisions (T4a / T4c)

### Log Collection Path (`wazuh/localfile.xml`)

- **Option A (Selected Default): Per-user wildcard `<location>`**
  - Linux: `/home/*/.open-shepherd/events.jsonl`
  - Windows: `C:\Users\*\.open-shepherd\events.jsonl` (Wazuh Windows agent supports `*` wildcards up to 1,000 files).
  - **Trade-off**: Zero setup per user and preserves `0700`/`0600` user isolation so users cannot read each other's logs, though the user can still delete/truncate their own log (mitigated by Wazuh FIM + `seq`/`prev_sha256`).
- **Option B (Hardened Alternative): Centralized `OPEN_SHEPHERD_LOG`**
  - Set `OPEN_SHEPHERD_LOG=/var/log/open-shepherd/events.jsonl` (or `C:\ProgramData\OpenShepherd\logs\events.jsonl`).
  - **Trade-off**: Single `localfile` path, but a shared writable file risks cross-user tampering or information disclosure unless hardened with append-only ACLs (`chattr +a` on Linux, or Windows `FILE_APPEND_DATA` without `DELETE`/`WRITE_DATA`).

### Storage Volume (`109100` Level 3 vs `logall_json`)

- **Selected**: Base rule `109100` at **`level="3"`** (standard Wazuh `log_alert_level` threshold is `3`).
- **Why**: At ~500–900 bytes per event and ~500–2,000 tool calls/developer/day, each endpoint generates **0.3–1.8 MB/day** (~10–55 MB/month). Indexing `109100` as level-3 alerts keeps all raw tool telemetry searchable in `wazuh-alerts-*` (including `SessionStart` heartbeats and `command_sha256`) **without** enabling global `logall_json=yes`, which would duplicate every unrelated OS/syslog event across the entire Wazuh cluster and multiply storage by 10–50×.

---

## 5. Missing Heartbeat Detection (T4d)

Wazuh has no native correlation rule for the absence of events. `wazuh/check-missing-heartbeat.mjs` queries the Wazuh Indexer (`wazuh-alerts-*`) for hosts seen in the last 7 days (or listed via `--hosts`) that have not emitted rule `109100`/`109101` within `--hours 24`, emitting JSON alerts and exiting `2`. Schedule via cron/systemd timer or configure an OpenSearch/Grafana no-data alert on `rule.id: (109100 OR 109101)` grouped by `agent.name`.

---

## 6. Enterprise Hardening & Telemetry Integrity (T5)

Because an unprivileged AI agent running as the user can modify user-owned `~/.claude/settings.json` or `~/.open-shepherd/events.jsonl`:

1. **Wazuh Syscheck FIM** (`wazuh/localfile.xml` + rules `109170`–`109174`) monitors `shepherd-hook.mjs`, `~/.claude/settings*.json`, `managed-settings.json`, and `~/.open-shepherd/events.jsonl` deletions/truncations (`size_after == 0`).
2. **Enterprise Managed Settings (Recommended Deployment Practice, Not Enforced in Repo)**:
   - Deploy `shepherd-hook.mjs` to a root/Admin-owned read-only path (`/opt/open-shepherd/agent-hooks/shepherd-hook.mjs` or `C:\Program Files\OpenShepherd\agent-hooks\shepherd-hook.mjs`).
   - Configure `/etc/claude-code/managed-settings.json` (Linux) or `C:\Program Files\ClaudeCode\managed-settings.json` (Windows) with `"allowManagedHooksOnly": true` and register `PreToolUse`, `PostToolUse`, `SessionStart`, and `SessionEnd` there so the agent cannot disable or bypass the hook via user-level settings.
