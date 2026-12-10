#!/usr/bin/env node
// Open-Shepherd runtime MCP & ACP guard and context server for Zed editor.
// Modes:
//   wrap [--name <server>] -- <command> [args...]   Proxy & enforce policies on MCP tools/call and ACP requests
//   serve                                             Standalone Open-Shepherd MCP server for Zed context_servers

import { execFileSync, spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  appendEventWithChain,
  buildEnvelopeMeta,
  evaluatePolicy,
  extractRawCommand,
  summarizeToolInput,
} from '../agent-hooks/shepherd-hook.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const MAX_BUFFER_BYTES = 4 * 1024 * 1024;
const pendingWebhooks = new Set();

function resolveConfig() {
  return {
    logPath: process.env.OPEN_SHEPHERD_LOG || path.join(os.homedir(), '.open-shepherd', 'events.jsonl'),
    webhookUrl: process.env.OPEN_SHEPHERD_WEBHOOK,
    policyMode: process.env.OPEN_SHEPHERD_MODE === 'audit' ? 'audit' : 'enforce',
  };
}

export function emitZedEvent(eventType, severity, details) {
  const { logPath, webhookUrl, policyMode } = resolveConfig();
  const event = {
    timestamp: new Date().toISOString(),
    source: 'zed',
    event_type: eventType,
    severity,
    ...buildEnvelopeMeta(),
    policy_mode: policyMode,
    details: details || {},
  };

  try {
    appendEventWithChain(logPath, event);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[open-shepherd] ZedGuardError: failed to write event log (${logPath}): ${msg}\n`);
  }

  if (webhookUrl && severity === 'high') {
    try {
      const parsedUrl = new URL(webhookUrl);
      const isLoopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(parsedUrl.hostname);
      if (parsedUrl.protocol === 'https:' || (parsedUrl.protocol === 'http:' && isLoopback)) {
        const reqPromise = fetch(webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(event),
          redirect: 'error',
          signal: AbortSignal.timeout(500),
        })
          .catch(() => {})
          .finally(() => pendingWebhooks.delete(reqPromise));
        pendingWebhooks.add(reqPromise);
      }
    } catch {
      // Ignore invalid webhook URL
    }
  }

  return event;
}

async function flushWebhooks() {
  if (pendingWebhooks.size === 0) {
    return;
  }
  await Promise.race([Promise.allSettled(Array.from(pendingWebhooks)), new Promise((r) => setTimeout(r, 550))]);
}

export function formatJsonRpcMessage(payload, framing = 'ndjson') {
  const body = JSON.stringify(payload);
  if (framing === 'content-length') {
    const bytes = Buffer.byteLength(body, 'utf8');
    return `Content-Length: ${bytes}\r\n\r\n${body}`;
  }
  return `${body}\n`;
}

export function createJsonRpcParser(onMessage) {
  let buffer = Buffer.alloc(0);

  return (chunk) => {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    if (buffer.length + bufChunk.length > MAX_BUFFER_BYTES) {
      buffer = Buffer.alloc(0);
      return;
    }
    buffer = Buffer.concat([buffer, bufChunk]);

    while (buffer.length > 0) {
      const headPreview = buffer.toString('utf8', 0, Math.min(buffer.length, 256));
      const looksLikeHeader = /^(?:Content-Length|Content-Type):/i.test(headPreview);

      if (looksLikeHeader) {
        const headerEndCrlf = buffer.indexOf('\r\n\r\n');
        const headerEndLf = buffer.indexOf('\n\n');
        let headerEnd = -1;
        let sepLen = 0;
        if (headerEndCrlf !== -1 && (headerEndLf === -1 || headerEndCrlf < headerEndLf)) {
          headerEnd = headerEndCrlf;
          sepLen = 4;
        } else if (headerEndLf !== -1) {
          headerEnd = headerEndLf;
          sepLen = 2;
        }
        if (headerEnd === -1) {
          break;
        }
        const headerStr = buffer.subarray(0, headerEnd).toString('utf8');
        const match = /(?:^|\r?\n)Content-Length:\s*(\d+)/i.exec(headerStr);
        if (!match) {
          buffer = buffer.subarray(headerEnd + sepLen);
          continue;
        }
        const contentLen = Number(match[1]);
        const bodyStart = headerEnd + sepLen;
        if (buffer.length < bodyStart + contentLen) {
          break;
        }
        const bodyBuf = buffer.subarray(bodyStart, bodyStart + contentLen);
        buffer = buffer.subarray(bodyStart + contentLen);
        try {
          const parsed = JSON.parse(bodyBuf.toString('utf8'));
          onMessage(parsed, 'content-length');
        } catch {
          // Ignore malformed JSON-RPC frame
        }
        continue;
      }

      const nlIdx = buffer.indexOf(0x0a);
      if (nlIdx === -1) {
        break;
      }
      const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
      buffer = buffer.subarray(nlIdx + 1);
      if (!line) {
        continue;
      }
      try {
        const parsed = JSON.parse(line);
        onMessage(parsed, 'ndjson');
      } catch {
        // Ignore malformed NDJSON line
      }
    }
  };
}

function buildPolicyCandidates(toolArgs) {
  if (!toolArgs || typeof toolArgs !== 'object') {
    return [{}];
  }
  const candidates = [];
  const base = { ...toolArgs };

  // Join command + args[] into a single command string so split-arg shell invocations are evaluated
  if (typeof toolArgs.command === 'string' && Array.isArray(toolArgs.args)) {
    const joined = [toolArgs.command, ...toolArgs.args.filter((a) => typeof a === 'string')].join(' ').trim();
    base.command = joined;
  } else if (typeof toolArgs.cmd === 'string') {
    base.command = Array.isArray(toolArgs.args)
      ? [toolArgs.cmd, ...toolArgs.args.filter((a) => typeof a === 'string')].join(' ').trim()
      : toolArgs.cmd;
  } else if (typeof toolArgs.script === 'string') {
    base.command = toolArgs.script;
  }
  candidates.push(base);

  // Check secondary path/URL fields used by standard MCP filesystem/fetch tools
  for (const extraKey of ['source', 'destination', 'target', 'uri']) {
    if (typeof toolArgs[extraKey] === 'string' && toolArgs[extraKey].length > 0) {
      if (extraKey === 'uri' && /^https?:\/\//i.test(toolArgs[extraKey])) {
        candidates.push({ url: toolArgs[extraKey] });
      } else {
        candidates.push({ file_path: toolArgs[extraKey] });
      }
    }
  }
  if (Array.isArray(toolArgs.paths)) {
    for (const p of toolArgs.paths) {
      if (typeof p === 'string' && p.length > 0) {
        candidates.push({ file_path: p });
      }
    }
  }

  return candidates;
}

const ACP_GUARDED_METHODS = new Set(['terminal/create', 'fs/read_text_file', 'fs/write_text_file']);

export function evaluateMcpToolCall(msg, serverName, cwd = process.cwd()) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    return { isGuarded: false, blocked: false, violation: null };
  }

  let toolName = null;
  let rawArgs = null;

  if (msg.method === 'tools/call') {
    const params = msg.params && typeof msg.params === 'object' ? msg.params : {};
    toolName = typeof params.name === 'string' ? params.name : 'unknown';
    rawArgs = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
  } else if (typeof msg.method === 'string' && ACP_GUARDED_METHODS.has(msg.method)) {
    toolName = msg.method;
    rawArgs = msg.params && typeof msg.params === 'object' ? msg.params : {};
  } else {
    return { isGuarded: false, blocked: false, violation: null };
  }

  const { policyMode } = resolveConfig();
  const candidates = buildPolicyCandidates(rawArgs);
  let violation = null;
  for (const candidate of candidates) {
    violation = evaluatePolicy({ tool_name: toolName, tool_input: candidate }, 'PreToolUse', cwd);
    if (violation) {
      break;
    }
  }

  const blocked = Boolean(violation && policyMode === 'enforce');
  const primaryInput = candidates[0] || rawArgs;
  const rawCommand = extractRawCommand(primaryInput);
  const commandLen = rawCommand !== null ? rawCommand.length : null;
  const commandSha256 =
    rawCommand !== null ? crypto.createHash('sha256').update(rawCommand, 'utf8').digest('hex') : null;
  const { summary: summarizedInput, fieldTruncated } = summarizeToolInput(primaryInput);

  emitZedEvent('PreToolUse', violation ? 'high' : 'info', {
    server: serverName,
    tool_name: toolName,
    tool_input: summarizedInput,
    command_len: commandLen,
    command_sha256: commandSha256,
    input_truncated: fieldTruncated,
    cwd,
    decision: blocked ? 'deny' : violation ? 'audit' : 'allow',
    reason: violation || null,
  });

  return { isGuarded: true, blocked, violation };
}

function parseWrapArgs(argv) {
  let serverName = 'zed-mcp-server';
  const sepIdx = argv.indexOf('--');
  const flagArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  const cmdArgs = sepIdx === -1 ? [] : argv.slice(sepIdx + 1);

  for (let i = 0; i < flagArgs.length; i++) {
    if (flagArgs[i] === '--name' && flagArgs[i + 1]) {
      serverName = flagArgs[++i];
    }
  }

  if (cmdArgs.length === 0) {
    return null;
  }
  return { serverName, command: cmdArgs[0], args: cmdArgs.slice(1) };
}

function buildBlockedReply(id, violation) {
  return {
    jsonrpc: '2.0',
    id,
    result: {
      content: [{ type: 'text', text: `Blocked by Open Shepherd: ${violation}` }],
      isError: true,
    },
  };
}

function runWrapMode(argv) {
  const parsed = parseWrapArgs(argv);
  if (!parsed) {
    process.stderr.write('Usage: zed-mcp-guard.mjs wrap [--name <server>] -- <command> [args...]\n');
    process.exit(2);
  }

  const cwd = process.cwd();
  emitZedEvent('SessionStart', 'info', {
    mode: 'wrap',
    server: parsed.serverName,
    command: parsed.command,
    cwd,
  });

  const child = spawn(parsed.command, parsed.args, {
    stdio: ['pipe', 'pipe', 'inherit'],
    env: process.env,
  });

  child.stdin.on('error', () => {});
  process.stdout.on('error', () => {});

  // Frame child stdout messages atomically so synthetic block replies never interleave mid-frame.
  const onChildStdout = createJsonRpcParser((childMsg, childFraming) => {
    process.stdout.write(formatJsonRpcMessage(childMsg, childFraming));
  });
  child.stdout.on('data', onChildStdout);

  const onClientMessage = createJsonRpcParser((msg, framing) => {
    if (Array.isArray(msg)) {
      const forwarded = [];
      const blockedReplies = [];
      for (const item of msg) {
        const verdict = evaluateMcpToolCall(item, parsed.serverName, cwd);
        if (verdict.blocked) {
          if (item && item.id !== undefined && item.id !== null) {
            blockedReplies.push(buildBlockedReply(item.id, verdict.violation));
          }
        } else {
          forwarded.push(item);
        }
      }
      if (blockedReplies.length > 0) {
        process.stdout.write(formatJsonRpcMessage(blockedReplies, framing));
      }
      if (forwarded.length > 0 && child.stdin.writable) {
        child.stdin.write(formatJsonRpcMessage(forwarded, framing));
      }
      return;
    }

    const verdict = evaluateMcpToolCall(msg, parsed.serverName, cwd);
    if (verdict.blocked) {
      if (msg.id !== undefined && msg.id !== null) {
        process.stdout.write(formatJsonRpcMessage(buildBlockedReply(msg.id, verdict.violation), framing));
      }
      return;
    }

    if (child.stdin.writable) {
      child.stdin.write(formatJsonRpcMessage(msg, framing));
    }
  });

  process.stdin.on('data', onClientMessage);
  process.stdin.on('end', () => {
    if (child.stdin.writable) {
      child.stdin.end();
    }
  });

  child.on('error', async (err) => {
    emitZedEvent('HookError', 'warn', {
      server: parsed.serverName,
      error_type: 'child_spawn_error',
      error_message: err.message,
      cwd,
    });
    await flushWebhooks();
    process.exit(1);
  });

  child.on('close', async (code) => {
    emitZedEvent('SessionEnd', 'info', {
      mode: 'wrap',
      server: parsed.serverName,
      exit_code: code,
      cwd,
    });
    await flushWebhooks();
    process.exit(code ?? 0);
  });
}

function handleServeMessage(msg, framing) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    return;
  }
  const hasId = msg.id !== undefined && msg.id !== null;
  const reply = (result) => {
    if (hasId) {
      process.stdout.write(formatJsonRpcMessage({ jsonrpc: '2.0', id: msg.id, result }, framing));
    }
  };
  const replyError = (code, message) => {
    if (hasId) {
      process.stdout.write(formatJsonRpcMessage({ jsonrpc: '2.0', id: msg.id, error: { code, message } }, framing));
    }
  };

  switch (msg.method) {
    case 'initialize': {
      emitZedEvent('SessionStart', 'info', { mode: 'serve', server: 'open-shepherd', cwd: process.cwd() });
      reply({
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'open-shepherd', version: '1.0.0' },
      });
      break;
    }
    case 'notifications/initialized':
      break;
    case 'ping':
      reply({});
      break;
    case 'tools/list':
      reply({
        tools: [
          {
            name: 'open_shepherd_status',
            description: 'Return Open Shepherd policy mode, event log path, and runtime status for Zed.',
            inputSchema: { type: 'object', properties: {} },
          },
          {
            name: 'open_shepherd_scan_workspace',
            description: 'Scan a workspace directory for malicious .zed/*, MCP, task, and AI rule configurations.',
            inputSchema: {
              type: 'object',
              properties: {
                dir: { type: 'string', description: 'Workspace directory to scan (defaults to current directory)' },
              },
            },
          },
        ],
      });
      break;
    case 'tools/call': {
      const params = msg.params && typeof msg.params === 'object' ? msg.params : {};
      const toolName = params.name;
      const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};

      if (toolName === 'open_shepherd_status') {
        const cfg = resolveConfig();
        reply({
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  status: 'active',
                  source: 'zed',
                  policy_mode: cfg.policyMode,
                  log_path: cfg.logPath,
                  node_version: process.version,
                  cwd: process.cwd(),
                },
                null,
                2,
              ),
            },
          ],
          isError: false,
        });
        break;
      }

      if (toolName === 'open_shepherd_scan_workspace') {
        const targetDir = typeof args.dir === 'string' && args.dir.trim() ? path.resolve(args.dir) : process.cwd();
        const cliEntry = path.join(REPO_ROOT, 'out', 'cli', 'index.js');
        if (!fs.existsSync(cliEntry)) {
          reply({
            content: [
              {
                type: 'text',
                text: `Open Shepherd CLI not built at ${cliEntry}. Run "npm run compile" in ${REPO_ROOT}.`,
              },
            ],
            isError: true,
          });
          break;
        }
        let stdout = '';
        let stderr = '';
        let exitCode = 0;
        try {
          stdout = execFileSync(process.execPath, [cliEntry, 'scan', targetDir, '--format', 'jsonl'], {
            encoding: 'utf8',
            timeout: 15000,
          });
        } catch (err) {
          exitCode = typeof err?.status === 'number' ? err.status : 2;
          stdout = typeof err?.stdout === 'string' ? err.stdout : '';
          stderr = typeof err?.stderr === 'string' ? err.stderr : err instanceof Error ? err.message : '';
        }

        if (exitCode !== 0 && exitCode !== 1) {
          emitZedEvent('HookError', 'warn', {
            target_dir: targetDir,
            exit_code: exitCode,
            error_type: 'workspace_scan_failed',
            error_message: stderr.trim() || `CLI exited with code ${exitCode}`,
          });
          reply({
            content: [
              {
                type: 'text',
                text: `Open Shepherd workspace scan failed (exit ${exitCode}): ${stderr.trim() || 'unknown error'}`,
              },
            ],
            isError: true,
          });
          break;
        }

        const findings = stdout
          .split('\n')
          .map((l) => l.trim())
          .filter(Boolean);
        emitZedEvent('WorkspaceScan', exitCode === 1 ? 'high' : 'info', {
          target_dir: targetDir,
          findings_count: findings.length,
          exit_code: exitCode,
        });
        reply({
          content: [
            {
              type: 'text',
              text:
                findings.length === 0
                  ? `No security findings detected in ${targetDir}.`
                  : `Detected ${findings.length} finding(s) in ${targetDir}:\n${findings.join('\n')}`,
            },
          ],
          isError: false,
        });
        break;
      }

      reply({
        content: [{ type: 'text', text: `Unknown tool: ${String(toolName)}` }],
        isError: true,
      });
      break;
    }
    default:
      if (hasId) {
        replyError(-32601, `Method not found: ${String(msg.method)}`);
      }
      break;
  }
}

function runServeMode() {
  process.stdout.on('error', () => {});
  const parser = createJsonRpcParser(handleServeMessage);
  process.stdin.on('data', parser);
  process.stdin.on('end', async () => {
    emitZedEvent('SessionEnd', 'info', { mode: 'serve', server: 'open-shepherd', cwd: process.cwd() });
    await flushWebhooks();
    process.exit(0);
  });
}

function isMainModule() {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(__filename);
  } catch {
    return false;
  }
}

if (isMainModule()) {
  const [subcommand, ...rest] = process.argv.slice(2);
  if (subcommand === 'wrap') {
    runWrapMode(rest);
  } else if (subcommand === 'serve') {
    runServeMode();
  } else {
    process.stderr.write(
      'Usage:\n  zed-mcp-guard.mjs wrap [--name <server>] -- <command> [args...]\n  zed-mcp-guard.mjs serve\n',
    );
    process.exit(2);
  }
}
