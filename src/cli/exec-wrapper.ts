/**
 * Universal CLI Exec Wrapper (`open-shepherd exec -- <agent>`)
 *
 * Wraps hookless CLI agents (Codex CLI, GitHub Copilot CLI, etc.) with
 * unsafe-CWD checks, embedded HTTP/CONNECT proxy guard pinning, and
 * hash-chained session lifecycle logging.
 */

import { spawn } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { appendChainedEvent } from '../daemon/hash-chain-log';
import { startEmbeddedProxyGuard } from '../daemon/process-proxy-guard';

export function isUnsafeExecCwd(cwd: string, homeDir: string = os.homedir()): { unsafe: boolean; reason?: string } {
  const normCwd = path.resolve(cwd).replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase() || '/';
  const normHome = path.resolve(homeDir).replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  const normDownloads = `${normHome}/downloads`;

  if (normCwd === '/' || /^[a-z]:$/.test(normCwd)) {
    return { unsafe: true, reason: `Refusing to launch agent in filesystem root: ${cwd}` };
  }
  if (normCwd === normHome) {
    return { unsafe: true, reason: `Refusing to launch agent directly in home directory: ${cwd}` };
  }
  if (normCwd === normDownloads) {
    return { unsafe: true, reason: `Refusing to launch agent in Downloads directory: ${cwd}` };
  }
  if (normCwd === '/tmp' || normCwd === '/var/tmp') {
    return { unsafe: true, reason: `Refusing to launch agent in shared temp directory: ${cwd}` };
  }
  if (normCwd === 'c:/windows' || normCwd === 'c:/windows/system32') {
    return { unsafe: true, reason: `Refusing to launch agent in Windows system directory: ${cwd}` };
  }
  return { unsafe: false };
}

function resolveWindowsCommand(command: string): { resolved: string; useShell: boolean } {
  if (process.platform !== 'win32') {
    return { resolved: command, useShell: false };
  }
  const lower = command.toLowerCase();
  if (lower.endsWith('.cmd') || lower.endsWith('.bat')) {
    return { resolved: command, useShell: true };
  }
  if (!path.extname(command)) {
    const pathDirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
    for (const dir of pathDirs) {
      const cmdPath = path.join(dir, `${command}.cmd`);
      if (fs.existsSync(cmdPath)) {
        return { resolved: cmdPath, useShell: true };
      }
      const exePath = path.join(dir, `${command}.exe`);
      if (fs.existsSync(exePath)) {
        return { resolved: exePath, useShell: false };
      }
    }
  }
  return { resolved: command, useShell: false };
}

export async function runExecCommand(
  args: string[],
  io: { stdout: (s: string) => void; stderr: (s: string) => void; homeDir?: string; cwd?: string },
): Promise<number> {
  if (args.includes('--help') || args.includes('-h')) {
    io.stdout(
      'Usage: open-shepherd exec [--mode <enforce|audit>] [--proxy-port <port>] [--no-proxy] [--log <path>] -- <command> [args...]',
    );
    return 0;
  }

  let mode: 'enforce' | 'audit' = 'enforce';
  let proxyPort = 0;
  let noProxy = false;
  let logPath: string | undefined;
  let cmdIndex = -1;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      cmdIndex = i + 1;
      break;
    }
    if (arg === '--mode') {
      const next = args[++i];
      if (next !== 'enforce' && next !== 'audit') {
        io.stderr('Invalid --mode (expected enforce or audit)');
        return 2;
      }
      mode = next;
    } else if (arg === '--proxy-port') {
      const next = Number(args[++i]);
      if (!Number.isInteger(next) || next < 0 || next > 65535) {
        io.stderr('Invalid --proxy-port');
        return 2;
      }
      proxyPort = next;
    } else if (arg === '--no-proxy') {
      noProxy = true;
    } else if (arg === '--log') {
      const next = args[++i];
      if (!next) {
        io.stderr('Missing value for --log');
        return 2;
      }
      logPath = next;
    } else if (arg.startsWith('-')) {
      io.stderr(`Unknown option "${arg}" for exec command`);
      return 2;
    } else {
      cmdIndex = i;
      break;
    }
  }

  if (cmdIndex === -1 || cmdIndex >= args.length) {
    io.stderr(
      'Usage: open-shepherd exec [--mode <enforce|audit>] [--proxy-port <port>] [--no-proxy] -- <command> [args...]',
    );
    return 2;
  }

  const command = args[cmdIndex];
  const commandArgs = args.slice(cmdIndex + 1);
  const effectiveHome = io.homeDir ?? os.homedir();
  const effectiveCwd = io.cwd ?? process.cwd();
  const effectiveLogPath =
    logPath || process.env.OPEN_SHEPHERD_LOG || path.join(effectiveHome, '.open-shepherd', 'events.jsonl');

  const cwdCheck = isUnsafeExecCwd(effectiveCwd, effectiveHome);
  if (cwdCheck.unsafe) {
    appendChainedEvent(effectiveLogPath, {
      timestamp: new Date().toISOString(),
      source: 'cli',
      event_type: 'ExecBlockedUnsafeCwd',
      severity: 'high',
      details: {
        command,
        cwd: effectiveCwd,
        mode,
        decision: mode === 'enforce' ? 'deny' : 'audit',
        reason: cwdCheck.reason,
      },
    });
    if (mode === 'enforce') {
      io.stderr(`[open-shepherd] ${cwdCheck.reason}`);
      return 1;
    }
    io.stderr(`[open-shepherd] WARN: ${cwdCheck.reason}`);
  }

  const proxy = noProxy
    ? null
    : await startEmbeddedProxyGuard({
        host: '127.0.0.1',
        port: proxyPort,
        mode,
        onEvent: ({ method, target, decision, reason }) => {
          if (decision === 'deny' || decision === 'audit') {
            try {
              appendChainedEvent(effectiveLogPath, {
                timestamp: new Date().toISOString(),
                source: 'proxy-guard',
                event_type: 'network_egress',
                severity: decision === 'deny' ? 'high' : 'warn',
                details: { method, target, decision, reason },
              });
            } catch {
              // Best-effort proxy logging
            }
          }
        },
      });

  const startMs = Date.now();
  appendChainedEvent(effectiveLogPath, {
    timestamp: new Date().toISOString(),
    source: 'cli',
    event_type: 'ExecSessionStart',
    severity: 'info',
    details: {
      command,
      args: commandArgs,
      cwd: effectiveCwd,
      mode,
      proxyUrl: proxy ? `http://${proxy.host}:${proxy.port}` : null,
    },
  });

  try {
    const childEnv: NodeJS.ProcessEnv = {
      ...process.env,
      OPEN_SHEPHERD_WRAPPED: '1',
      OPEN_SHEPHERD_MODE: mode,
      OPEN_SHEPHERD_LOG: effectiveLogPath,
    };
    if (proxy) {
      const proxyUrl = `http://${proxy.host}:${proxy.port}`;
      childEnv.HTTP_PROXY = proxyUrl;
      childEnv.HTTPS_PROXY = proxyUrl;
      childEnv.http_proxy = proxyUrl;
      childEnv.https_proxy = proxyUrl;
      childEnv.NO_PROXY = 'localhost,127.0.0.1,::1';
      childEnv.no_proxy = 'localhost,127.0.0.1,::1';
    }

    const { resolved, useShell } = resolveWindowsCommand(command);
    const exitCode = await new Promise<number>((resolve) => {
      const child = spawn(resolved, commandArgs, {
        cwd: effectiveCwd,
        env: childEnv,
        stdio: 'inherit',
        shell: useShell,
      });
      child.on('error', (err) => {
        io.stderr(`[open-shepherd] Failed to launch "${command}": ${err.message}`);
        resolve(1);
      });
      child.on('close', (code) => {
        resolve(typeof code === 'number' ? code : 1);
      });
    });

    appendChainedEvent(effectiveLogPath, {
      timestamp: new Date().toISOString(),
      source: 'cli',
      event_type: 'ExecSessionEnd',
      severity: 'info',
      details: { command, cwd: effectiveCwd, exitCode, durationMs: Date.now() - startMs },
    });
    return exitCode;
  } finally {
    if (proxy) {
      await proxy.stop();
    }
  }
}
