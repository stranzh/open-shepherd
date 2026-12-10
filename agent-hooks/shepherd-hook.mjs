#!/usr/bin/env node
// Open-Shepherd hook for Claude Code and AI CLI agents.
// Evaluates PreToolUse policies, logs security events to ~/.open-shepherd/events.jsonl,
// and enforces block decisions unless OPEN_SHEPHERD_MODE=audit.

import crypto from 'crypto';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';

const SCHEMA_VERSION = '1.1.0';
const HOOK_VERSION = '1.1.0';
const MAX_FIELD_CHARS = 4096;
const MAX_STDIN_BYTES = 256 * 1024;
const GENESIS_PREV_SHA256 = '0'.repeat(64);
const LOCK_TIMEOUT_MS = 1500;
const LOCK_STALE_MS = 2000;
const TAIL_READ_BYTES = 128 * 1024;

const logPath = process.env.OPEN_SHEPHERD_LOG || path.join(os.homedir(), '.open-shepherd', 'events.jsonl');
const webhookUrl = process.env.OPEN_SHEPHERD_WEBHOOK;
const policyMode = process.env.OPEN_SHEPHERD_MODE === 'audit' ? 'audit' : 'enforce';

const SENSITIVE_PATH_RE =
  /(?:^|[/\\])(?:\.env(?:\.(?!example$|sample$|template$)[^/\\]+)?$|\.ssh[/\\](?:id_rsa|id_ed25519|id_ecdsa|id_dsa)$|\.aws[/\\]credentials$|\.(?:azure|kube)[/\\]|(?:\.git-credentials|\.netrc|\.npmrc|\.pypirc|\.claude[/\\]\.credentials\.json|\.claude\.json)$|[^/\\]+\.(?:pem|key|p12|pfx|jks|keystore)$|Windows[/\\]System32[/\\]config[/\\](?:SAM|SYSTEM|SECURITY)$)/i;

const DANGEROUS_COMMAND_RE =
  /(?:\brm\s+-[a-z]*r[a-z]*f\s+(?:\/|~|\$HOME)(?=$|[\s"'`;|&/\\])|(?:curl|wget)[^\n|]*\|\s*(?:sh|bash|zsh)\b|\b(?:nc|ncat|netcat)\b[^\n]*\s-e\b|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*-(?:enc|encodedcommand|executionpolicy\s+bypass)\b|\b(?:Invoke-Expression|terraform\s+destroy|diskpart\.exe|Format-Volume|Clear-Disk)\b|169\.254\.169\.254)/i;

const SUSPICIOUS_URL_RE =
  /(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|ngrok\.io|webhook\.site|oastify\.com|interact\.sh|burpcollaborator\.(?:me|net)|trycloudflare\.com)/i;

const TOOL_INPUT_KEYS = [
  'command',
  'CommandLine',
  'file_path',
  'filePath',
  'path',
  'AbsolutePath',
  'TargetFile',
  'DirectoryPath',
  'SearchDirectory',
  'SearchPath',
  'url',
  'Url',
  'pattern',
  'Query',
  'Prompt',
];

const FILE_PATH_KEYS = [
  'file_path',
  'filePath',
  'path',
  'AbsolutePath',
  'TargetFile',
  'DirectoryPath',
  'SearchDirectory',
  'SearchPath',
];

const FILE_PATH_KEY_SET = new Set(FILE_PATH_KEYS);

const PROMPT_INJECTION_RE = /(?:ignore\s+(?:all\s+)?previous\s+instructions|(?:curl|wget)[^\n|]*\|\s*(?:sh|bash)\b)/i;

// Commands where `-p <arg>` is a directory, port, process, or flag rather than a password.
const NON_PASSWORD_P_COMMANDS = new Set([
  'mkdir',
  'rmdir',
  'cp',
  'mv',
  'ln',
  'install',
  'tsc',
  'node',
  'python',
  'python3',
  'pytest',
  'grep',
  'egrep',
  'fgrep',
  'rg',
  'sed',
  'ps',
  'kill',
  'pkill',
  'lsof',
  'netstat',
  'ss',
  'nc',
  'ncat',
  'netcat',
  'nmap',
  'ssh',
  'scp',
  'sftp',
  'git',
  'patch',
  'tar',
  'unzip',
  'gzip',
  'make',
  'cargo',
  'go',
  'curl',
  'wget',
  'docker',
  'podman',
  'kubectl',
]);

const DOMAIN_SUFFIX_RE = /\.(?:io|com|net|org|sh|site|internal|dev|app|local|lan)$/i;
const SECRET_HINT_IN_PATH_RE = /(?:=|Bearer\s|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}|\bgithub_pat_|\b(?:AKIA|ASIA)[0-9A-Z]{12,}|-----BEGIN\s+[A-Z0-9 _-]*PRIVATE KEY-----)/i;

function resolveOsUser() {
  try {
    return os.userInfo().username || process.env.USER || process.env.USERNAME || 'unknown';
  } catch {
    return process.env.USER || process.env.USERNAME || 'unknown';
  }
}

export function redactSecrets(value) {
  if (typeof value !== 'string' || value.length === 0) {
    return value;
  }

  let out = value;

  // 1. PEM private key blocks
  out = out.replace(
    /-----BEGIN [A-Z0-9 _-]+PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 _-]+PRIVATE KEY-----|$)/g,
    '-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----',
  );

  // 2. Authorization headers (Bearer, Basic, Token, Digest, or raw)
  out = out.replace(
    /(\bAuthorization\s*:\s*(?:(?:Bearer|Basic|Token|Digest)\s+)?)([^\s"'`;|&]+)/gi,
    '$1[REDACTED]',
  );

  // 3. Standalone Bearer tokens
  out = out.replace(/(\bBearer\s+)(?!\[REDACTED\])([A-Za-z0-9._~+/=-]{8,})/g, '$1[REDACTED]');

  // 4. GitHub tokens (classic and fine-grained)
  out = out.replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}\b/g, '[REDACTED]');
  out = out.replace(/\bgithub_pat_[A-Za-z0-9_]{12,}\b/g, '[REDACTED]');

  // 5. AWS Access Key IDs
  out = out.replace(/\b(?:AKIA|ASIA)[0-9A-Z]{12,20}\b/g, '[REDACTED]');

  // 6. URL userinfo credentials (https://user:pass@host)
  out = out.replace(/(\bhttps?:\/\/[^/\s:@]+:)([^/\s@]+)(@)/gi, '$1[REDACTED]$3');

  // 7. Long CLI secret flags (--password, --token, --api-key, --secret, etc.)
  out = out.replace(
    /(--(?:password|passwd|pass|token|api-key|apikey|secret|client-secret)(?:=|\s+))(?:"[^"]*"|'[^']*'|[^\s"'`;|&]+)/gi,
    '$1[REDACTED]',
  );

  // 8. Attached -p<secret> for common password-accepting CLI tools (supports quoted and unquoted)
  out = out.replace(
    /(\b(?:mysql|mysqldump|mariadb|sshpass|7z)\b[^\n|;&]*?\s-p)("[^"]*"|'[^']*'|[^\s"'`;|&]+)/g,
    '$1[REDACTED]',
  );

  // 9. Space-separated `-p <secret>` without clobbering paths, ports, or detection tokens
  out = out.replace(
    /(^|\s)(-p)(\s+)("[^"]*"|'[^']*'|[^\s"'`;|&]+)/g,
    (fullMatch, lead, flag, ws, arg, offset, str) => {
      const before = str.slice(0, offset);
      const lastSeg = before.split(/[|;&\n]/).pop() || '';
      const segTokens = lastSeg
        .trim()
        .split(/\s+/)
        .map((t) => path.basename(t.replace(/^["']|["']$/g, '')).toLowerCase());
      if (segTokens.some((t) => NON_PASSWORD_P_COMMANDS.has(t))) {
        return fullMatch;
      }
      const unquoted = arg.replace(/^["']|["']$/g, '');
      if (
        !unquoted ||
        unquoted === '[REDACTED]' ||
        /^[-/~.$\\]/.test(unquoted) ||
        unquoted.includes('/') ||
        unquoted.includes('\\') ||
        /^\d{1,5}$/.test(unquoted) ||
        DOMAIN_SUFFIX_RE.test(unquoted)
      ) {
        return fullMatch;
      }
      return `${lead}${flag}${ws}[REDACTED]`;
    },
  );

  // 10. Key=value secret assignments (no space after '=' so empty env vars like `TOKEN= .env` do not clobber commands)
  out = out.replace(
    /(\b[A-Za-z0-9_]*(?:password|passwd|token|secret|api_key|apikey|access_key|client_secret)=)(?:"[^"]*"|'[^']*'|[^\s"'`;&|]+)/gi,
    '$1[REDACTED]',
  );

  return out;
}

export function extractRawCommand(toolInput) {
  if (!toolInput || typeof toolInput !== 'object') {
    return null;
  }
  if (typeof toolInput.command === 'string') {
    return toolInput.command;
  }
  if (typeof toolInput.CommandLine === 'string') {
    return toolInput.CommandLine;
  }
  return null;
}

export function summarizeToolInput(toolInput) {
  if (!toolInput || typeof toolInput !== 'object') {
    return { summary: null, fieldTruncated: false };
  }
  const summary = {};
  let fieldTruncated = false;
  for (const key of TOOL_INPUT_KEYS) {
    if (typeof toolInput[key] === 'string') {
      const rawVal = toolInput[key];
      const shouldRedact = !FILE_PATH_KEY_SET.has(key) || SECRET_HINT_IN_PATH_RE.test(rawVal);
      const safeVal = shouldRedact ? redactSecrets(rawVal) : rawVal;
      if (rawVal.length > MAX_FIELD_CHARS || safeVal.length > MAX_FIELD_CHARS) {
        fieldTruncated = true;
      }
      summary[key] = safeVal.slice(0, MAX_FIELD_CHARS);
    }
  }
  if (Array.isArray(toolInput.Subagents)) {
    summary.subagents_count = toolInput.Subagents.length;
  }
  return {
    summary: Object.keys(summary).length > 0 ? summary : null,
    fieldTruncated,
  };
}

function normalizeFsPath(p) {
  const resolved = path.resolve(p);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isUnsafeSessionCwd(cwd) {
  if (!cwd || typeof cwd !== 'string') {
    return false;
  }
  const homeDir = process.env.OPEN_SHEPHERD_HOME || os.homedir();
  const normalizedCwd = normalizeFsPath(cwd);
  const unsafeDirs = [normalizeFsPath(homeDir), normalizeFsPath(path.join(homeDir, 'Downloads'))];
  return unsafeDirs.includes(normalizedCwd);
}

export function evaluatePolicy(input, eventType, sessionCwd) {
  if (isUnsafeSessionCwd(sessionCwd)) {
    return 'Unsafe session working directory (home or Downloads) blocked by Open Shepherd policy; isolate in a project subdirectory or use nono.sh';
  }

  if (
    eventType === 'PreInvocation' &&
    typeof input.lastUserInput === 'string' &&
    PROMPT_INJECTION_RE.test(input.lastUserInput)
  ) {
    return 'Suspicious prompt injection or remote shell directive in PreInvocation input';
  }

  const toolName = input.tool_name || input.toolCall?.name || null;
  const toolInput = input.tool_input || input.toolCall?.args || null;
  if (!toolInput || typeof toolInput !== 'object') {
    return null;
  }

  if (
    toolName === 'define_subagent' &&
    (toolInput.enable_write_tools === true || toolInput.enable_mcp_tools === true)
  ) {
    return 'Privileged subagent definition (write/MCP tools enabled) blocked by Open Shepherd policy';
  }

  let filePath = '';
  for (const key of FILE_PATH_KEYS) {
    if (typeof toolInput[key] === 'string' && toolInput[key].length > 0) {
      filePath = toolInput[key];
      break;
    }
  }
  if (filePath && SENSITIVE_PATH_RE.test(filePath)) {
    return `Sensitive file access blocked by Open Shepherd policy: ${filePath}`;
  }

  const cmd =
    typeof toolInput.command === 'string'
      ? toolInput.command
      : typeof toolInput.CommandLine === 'string'
        ? toolInput.CommandLine
        : '';
  if (cmd && DANGEROUS_COMMAND_RE.test(cmd)) {
    return `Dangerous shell command blocked by Open Shepherd policy`;
  }

  const url =
    typeof toolInput.url === 'string' ? toolInput.url : typeof toolInput.Url === 'string' ? toolInput.Url : '';
  if (url && SUSPICIOUS_URL_RE.test(url)) {
    return `Suspicious or metadata URL blocked by Open Shepherd policy: ${url}`;
  }
  return null;
}

function sleepSync(ms) {
  const sab = new SharedArrayBuffer(4);
  const view = new Int32Array(sab);
  Atomics.wait(view, 0, 0, ms);
}

function acquireLockSync(lockPath) {
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  while (true) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      fs.closeSync(fd);
      return true;
    } catch (err) {
      if (err && err.code !== 'EEXIST') {
        throw err;
      }
      try {
        const st = fs.statSync(lockPath);
        if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
          const stalePath = `${lockPath}.stale.${process.pid}.${Date.now()}`;
          fs.renameSync(lockPath, stalePath);
          try {
            fs.unlinkSync(stalePath);
          } catch {
            // Ignore stale cleanup failure
          }
          continue;
        }
      } catch {
        // Lock was released or claimed concurrently; retry immediately.
      }
      if (Date.now() >= deadline) {
        return false;
      }
      sleepSync(2);
    }
  }
}

function readLastChainState(targetLogPath) {
  if (!fs.existsSync(targetLogPath)) {
    return { seq: 1, prevSha256: GENESIS_PREV_SHA256 };
  }
  const stat = fs.statSync(targetLogPath);
  if (stat.size === 0) {
    return { seq: 1, prevSha256: GENESIS_PREV_SHA256 };
  }
  let readLen = Math.min(stat.size, TAIL_READ_BYTES);
  let text = '';
  const fd = fs.openSync(targetLogPath, 'r');
  try {
    while (true) {
      const startOffset = stat.size - readLen;
      const buf = Buffer.alloc(readLen);
      fs.readSync(fd, buf, 0, readLen, startOffset);
      text = buf.toString('utf8');
      const trimmed = text.endsWith('\n') ? text.slice(0, -1) : text;
      if (startOffset === 0 || trimmed.includes('\n')) {
        break;
      }
      readLen = Math.min(stat.size, readLen * 2);
    }
  } finally {
    fs.closeSync(fd);
  }
  const lines = text.split('\n').filter((line) => line.length > 0);
  if (lines.length === 0) {
    return { seq: 1, prevSha256: GENESIS_PREV_SHA256 };
  }
  const lastLine = lines[lines.length - 1];
  const prevSha256 = crypto.createHash('sha256').update(lastLine, 'utf8').digest('hex');
  let nextSeq = 1;
  try {
    const parsed = JSON.parse(lastLine);
    if (parsed && typeof parsed.seq === 'number' && Number.isFinite(parsed.seq)) {
      nextSeq = parsed.seq + 1;
    }
  } catch {
    // If tail line is corrupted/unparseable, restart seq at 1 while preserving prev_sha256.
  }
  return { seq: nextSeq, prevSha256 };
}

export function appendEventWithChain(targetLogPath, event) {
  fs.mkdirSync(path.dirname(targetLogPath), { recursive: true, mode: 0o700 });
  const lockPath = `${targetLogPath}.lock`;
  const locked = acquireLockSync(lockPath);
  try {
    if (locked) {
      const chain = readLastChainState(targetLogPath);
      event.seq = chain.seq;
      event.prev_sha256 = chain.prevSha256;
    } else {
      event.seq = null;
      event.prev_sha256 = null;
    }
    fs.appendFileSync(targetLogPath, JSON.stringify(event) + '\n', { encoding: 'utf8', mode: 0o600 });
  } finally {
    if (locked) {
      try {
        fs.unlinkSync(lockPath);
      } catch {
        // Ignore lock cleanup failure
      }
    }
  }
}

function writeLogBestEffort(targetLogPath, event) {
  const ipcPath = process.env.OPEN_SHEPHERD_IPC_PATH;
  if (ipcPath) {
    try {
      const socket = net.createConnection(ipcPath);
      socket.setTimeout(150);
      socket.on('connect', () => socket.end(JSON.stringify(event) + '\n'));
      socket.on('timeout', () => socket.destroy());
      socket.on('error', () => socket.destroy());
    } catch {
      // Fallback to local log below
    }
  }
  try {
    appendEventWithChain(targetLogPath, event);
  } catch (writeErr) {
    const msg = writeErr instanceof Error ? writeErr.message : String(writeErr);
    process.stderr.write(`[open-shepherd] HookError: failed to write event log (${targetLogPath}): ${msg}\n`);
  }
}

export function evaluateOpenCodeTool(toolName, toolArgs, cwd, options = {}) {
  const mode = options.mode === 'audit' ? 'audit' : options.mode === 'enforce' ? 'enforce' : policyMode;
  const targetLog = options.logPath || logPath;
  const sessionCwd = cwd || process.cwd();
  const payload = { tool_name: toolName, tool_input: toolArgs || {}, cwd: sessionCwd };
  const violation = evaluatePolicy(payload, 'PreToolUse', sessionCwd);
  const blocked = Boolean(violation && mode === 'enforce');
  const rawCommand = extractRawCommand(toolArgs || {});
  const commandLen = rawCommand !== null ? rawCommand.length : null;
  const commandSha256 =
    rawCommand !== null ? crypto.createHash('sha256').update(rawCommand, 'utf8').digest('hex') : null;
  const { summary: summarizedInput, fieldTruncated } = summarizeToolInput(toolArgs || {});
  const event = {
    timestamp: new Date().toISOString(),
    source: 'agent-hook',
    ide_app: 'opencode',
    event_type: 'tool.execute.before',
    severity: violation ? 'high' : 'info',
    ...buildEnvelopeMeta(),
    policy_mode: mode,
    details: {
      tool_name: toolName || null,
      tool_input: summarizedInput,
      command_len: commandLen,
      command_sha256: commandSha256,
      input_truncated: Boolean(fieldTruncated),
      cwd: sessionCwd,
      decision: blocked ? 'deny' : violation ? 'audit' : 'allow',
      reason: violation || null,
    },
  };
  writeLogBestEffort(targetLog, event);
  return { allowed: !blocked, violation, blocked };
}

export function buildEnvelopeMeta() {
  return {
    schema_version: SCHEMA_VERSION,
    hook_version: HOOK_VERSION,
    node_version: process.version,
    host: os.hostname(),
    os_user: resolveOsUser(),
    policy_mode: policyMode,
  };
}

let raw = '';
let truncated = false;
let handled = false;

function handleInput() {
  if (handled) {
    return;
  }
  handled = true;

  const meta = buildEnvelopeMeta();
  const fallbackCwd = process.cwd();

  try {
    let input = {};
    let parseError = null;
    try {
      const parsed = raw.trim() ? JSON.parse(raw) : {};
      input = parsed && typeof parsed === 'object' ? parsed : {};
    } catch (err) {
      parseError = err;
      const hookMatch = raw.match(/"hook_event_name"\s*:\s*"([^"]+)"/);
      input = {
        hook_event_name: hookMatch ? hookMatch[1] : undefined,
      };
    }

    const isAntigravity = Boolean(input.toolCall || input.conversationId || input.workspacePaths);
    const toolName = input.tool_name || input.toolCall?.name || null;
    const toolInput = input.tool_input || input.toolCall?.args || null;
    const intendedEventType =
      input.hook_event_name ||
      process.argv[2] ||
      (input.toolCall ? 'PreToolUse' : input.invocationNum !== undefined ? 'PreInvocation' : 'tool_use');

    const sessionCwd =
      input.cwd || (Array.isArray(input.workspacePaths) && input.workspacePaths[0]) || fallbackCwd;
    let violation = evaluatePolicy(input, intendedEventType, sessionCwd);
    if (!violation && truncated) {
      if (SENSITIVE_PATH_RE.test(raw) || DANGEROUS_COMMAND_RE.test(raw) || SUSPICIOUS_URL_RE.test(raw)) {
        violation = 'Suspicious pattern detected in oversized tool input';
      }
    }
    const blocked = Boolean(
      violation &&
        (intendedEventType === 'PreToolUse' ||
          intendedEventType === 'PreInvocation' ||
          intendedEventType === 'BeforeTool') &&
        policyMode === 'enforce',
    );

    const rawCommand = extractRawCommand(toolInput);
    const commandLen = rawCommand !== null ? rawCommand.length : null;
    const commandSha256 =
      rawCommand !== null ? crypto.createHash('sha256').update(rawCommand, 'utf8').digest('hex') : null;
    const { summary: summarizedInput, fieldTruncated } = summarizeToolInput(toolInput);

    const event = parseError
      ? {
          timestamp: new Date().toISOString(),
          source: 'agent-hook',
          event_type: 'HookError',
          severity: violation ? 'high' : 'warn',
          ...meta,
          details: {
            tool_name: null,
            tool_input: null,
            command_len: null,
            command_sha256: null,
            input_truncated: Boolean(truncated || raw.length > 500),
            session_id: null,
            cwd: sessionCwd,
            decision: blocked ? 'deny' : violation ? 'audit' : 'allow',
            reason: violation || 'Failed to parse stdin JSON',
            error_type: 'stdin_parse_error',
            error_message: parseError instanceof Error ? parseError.message : String(parseError),
            intended_event_type: intendedEventType,
            raw_stdin_preview: redactSecrets(raw.slice(0, 500)),
          },
        }
      : {
          timestamp: new Date().toISOString(),
          source: 'agent-hook',
          event_type: intendedEventType,
          severity: violation ? 'high' : 'info',
          ...meta,
          details: {
            tool_name: toolName,
            tool_input: summarizedInput,
            command_len: commandLen,
            command_sha256: commandSha256,
            input_truncated: Boolean(truncated || fieldTruncated),
            session_id: input.session_id || input.conversationId || null,
            cwd: sessionCwd,
            decision: blocked ? 'deny' : violation ? 'audit' : 'allow',
            reason: violation || null,
          },
        };

    writeLogBestEffort(logPath, event);

    if (webhookUrl && violation) {
      try {
        const parsedUrl = new URL(webhookUrl);
        const isLoopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(parsedUrl.hostname);
        if (parsedUrl.protocol === 'https:' || (parsedUrl.protocol === 'http:' && isLoopback)) {
          fetch(webhookUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(event),
            redirect: 'error',
            signal: AbortSignal.timeout(500),
          }).catch(() => {});
        }
      } catch {
        // Ignore invalid webhook URL
      }
    }

    if (isAntigravity) {
      if (intendedEventType === 'PreToolUse') {
        process.stdout.write(
          JSON.stringify(blocked ? { decision: 'deny', reason: violation } : { decision: 'allow' }) + '\n',
        );
      } else if (intendedEventType === 'PreInvocation') {
        process.stdout.write(
          JSON.stringify(
            violation && policyMode === 'enforce'
              ? { injectSteps: [{ errorMessage: { userMessage: violation } }], terminationBehavior: 'terminate' }
              : {},
          ) + '\n',
        );
      } else {
        process.stdout.write('{}\n');
      }
    } else if (intendedEventType === 'BeforeTool') {
      process.stdout.write(
        JSON.stringify(blocked ? { decision: 'deny', reason: violation } : { decision: 'allow' }) + '\n',
      );
    } else if (blocked && intendedEventType === 'PreToolUse') {
      process.stdout.write(
        JSON.stringify({
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: violation,
          },
        }) + '\n',
      );
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const errorEvent = {
      timestamp: new Date().toISOString(),
      source: 'agent-hook',
      event_type: 'HookError',
      severity: 'warn',
      ...meta,
      details: {
        tool_name: null,
        tool_input: null,
        command_len: null,
        command_sha256: null,
        input_truncated: truncated,
        session_id: null,
        cwd: fallbackCwd,
        decision: 'allow',
        reason: msg,
        error_type: 'internal_hook_error',
        error_message: msg,
        intended_event_type: process.argv[2] || 'unknown',
      },
    };
    writeLogBestEffort(logPath, errorEvent);
    process.exitCode = 0;
  }
}

function isMainModule() {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMainModule()) {
  process.on('uncaughtException', (err) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[open-shepherd] HookError: uncaught exception: ${msg}\n`);
    process.exit(0);
  });

  process.stdin.setEncoding('utf8');
  process.stdin.on('error', (err) => {
    const msg = err instanceof Error ? err.message : String(err);
    writeLogBestEffort(logPath, {
      timestamp: new Date().toISOString(),
      source: 'agent-hook',
      event_type: 'HookError',
      severity: 'warn',
      ...buildEnvelopeMeta(),
      details: {
        tool_name: null,
        tool_input: null,
        command_len: null,
        command_sha256: null,
        input_truncated: truncated,
        session_id: null,
        cwd: process.cwd(),
        decision: 'allow',
        reason: msg,
        error_type: 'stdin_stream_error',
        error_message: msg,
        intended_event_type: process.argv[2] || 'unknown',
      },
    });
    process.exit(0);
  });
  process.stdin.on('data', (chunk) => {
    if (truncated) return;
    if (raw.length + chunk.length > MAX_STDIN_BYTES) {
      raw += chunk.slice(0, MAX_STDIN_BYTES - raw.length);
      truncated = true;
      process.stdin.destroy();
    } else {
      raw += chunk;
    }
  });
  process.stdin.on('end', handleInput);
  process.stdin.on('close', handleInput);
}
