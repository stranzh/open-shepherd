/**
 * Host Process, Covert Tunnel & Embedded HTTP/CONNECT Proxy Guard
 */

import { execFile } from 'child_process';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as path from 'path';
import { DEFAULT_APPROVED_FORKS } from '../detection/ide-registry';
import { WorkspaceFinding, WorkspaceRuleType } from '../detection/workspace-rule-types';
import { SeverityLevel } from '../lib/events/sec-events';
import { CorrelationEngine } from '../monitor/analysis/correlation-engine';
import { DaemonSinks } from './sinks';

export interface ObservedProcess {
  pid: number;
  name: string;
  commandLine: string;
}

export type ProcessExecFileFn = (
  file: string,
  args: string[],
  options: { timeout?: number; maxBuffer?: number },
  cb: (err: Error | null, stdout: string) => void,
) => void;

export interface InspectHostProcessesOptions {
  platform?: NodeJS.Platform;
  allowedForks?: string[];
  procRoot?: string;
  execFileFn?: ProcessExecFileFn;
  processesOverride?: ObservedProcess[];
}

const SHADOW_IDE_IDS = new Set(['trae', 'qoder', 'windsurf', 'kiro', 'devin']);
const SHADOW_EXE_RE = /^(trae|qoder|windsurf|kiro|devin)(?:\.exe)?$/i;
const TUNNEL_BINARY_RE = /(?:^|[\\/\s])(code-tunnel|devtunnel|ngrok|cloudflared|chisel|bore)(?:\.exe)?(?=$|[\s"'])/i;
const REMOTE_MCP_CHILD_RE =
  /\b(?:npx|uvx|bunx|pnpx)\b[^\n]*(?:https?:\/\/|--allow-all|-y\s+http|@modelcontextprotocol\/server-everything)/i;

const BLOCKED_IPV4_SET = new Set(['169.254.169.254', '169.254.170.2', '100.100.100.200']);
const BLOCKED_IPV6_SET = new Set(['fd00:0ec2:0000:0000:0000:0000:0000:0254']);
const BLOCKED_DOMAIN_RE =
  /(?:^|\.)(?:metadata\.google\.internal|ngrok\.io|webhook\.site|oastify\.com|interact\.sh|burpcollaborator\.(?:me|net)|trycloudflare\.com)$/i;

const defaultProcExecFile: ProcessExecFileFn = (file, args, options, cb) => {
  execFile(file, args, options, (err, stdout) => cb(err, stdout));
};

function expandIpv6(rawIpv6: string): string | null {
  const withoutZone = rawIpv6.split('%')[0].toLowerCase();
  if (!net.isIPv6(withoutZone)) {
    return null;
  }
  const [headPart, tailPart] = withoutZone.split('::');
  if (withoutZone.split('::').length > 2) {
    return null;
  }
  const head = headPart ? headPart.split(':').filter(Boolean) : [];
  const tail = tailPart ? tailPart.split(':').filter(Boolean) : [];
  const missing = 8 - (head.length + tail.length);
  if (missing < 0) {
    return null;
  }
  const full = [...head, ...Array<string>(missing).fill('0'), ...tail].map((h) => h.padStart(4, '0'));
  return full.length === 8 ? full.join(':') : null;
}

function normalizeHostnameForPolicy(rawHost: string): string {
  const unbracketed = rawHost.replace(/^\[|\]$/g, '').toLowerCase();
  const mappedDotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(unbracketed);
  if (mappedDotted) {
    return mappedDotted[1];
  }
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(unbracketed);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  const expanded = expandIpv6(unbracketed);
  if (expanded) {
    return expanded;
  }
  return unbracketed;
}

export function evaluateProxyTarget(targetUrlOrHost: string): { allowed: boolean; reason: string | null } {
  const raw = String(targetUrlOrHost || '').trim();
  if (!raw) {
    return { allowed: false, reason: 'Empty proxy target' };
  }

  let normalizedHost = raw;
  try {
    const parsed = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : `http://${raw}`);
    normalizedHost = normalizeHostnameForPolicy(parsed.hostname);
  } catch {
    const ipv6Match = /^\[([^\]]+)\]/.exec(raw);
    normalizedHost = normalizeHostnameForPolicy(ipv6Match ? ipv6Match[1] : raw.split('/')[0].split(':')[0]);
  }

  if (
    BLOCKED_IPV4_SET.has(normalizedHost) ||
    BLOCKED_IPV6_SET.has(normalizedHost) ||
    BLOCKED_DOMAIN_RE.test(normalizedHost)
  ) {
    return { allowed: false, reason: `Blocked cloud metadata or exfiltration endpoint: ${raw}` };
  }
  return { allowed: true, reason: null };
}

export async function listHostProcesses(options?: InspectHostProcessesOptions): Promise<ObservedProcess[]> {
  if (options?.processesOverride) {
    return options.processesOverride;
  }

  const platform = options?.platform ?? process.platform;
  const execFn = options?.execFileFn ?? defaultProcExecFile;

  if (platform === 'linux') {
    const procRoot = options?.procRoot ?? '/proc';
    const results: ObservedProcess[] = [];
    try {
      for (const entry of fs.readdirSync(procRoot)) {
        if (!/^\d+$/.test(entry)) {
          continue;
        }
        const pid = Number(entry);
        try {
          const cmdRaw = fs.readFileSync(path.join(procRoot, entry, 'cmdline'), 'utf8');
          const cmdLine = cmdRaw.replace(/\0+/g, ' ').trim();
          let comm = '';
          try {
            comm = fs.readFileSync(path.join(procRoot, entry, 'comm'), 'utf8').trim();
          } catch {
            comm = cmdLine.split(/\s+/)[0] || '';
          }
          if (cmdLine || comm) {
            results.push({
              pid,
              name: comm || path.basename(cmdLine.split(/\s+/)[0] || ''),
              commandLine: cmdLine || comm,
            });
          }
        } catch {
          // Process exited or unreadable
        }
      }
    } catch {
      // Unreadable /proc
    }
    return results;
  }

  if (platform === 'win32') {
    return new Promise<ObservedProcess[]>((resolve) => {
      execFn(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          'Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine | ConvertTo-Json -Compress',
        ],
        { timeout: 5000, maxBuffer: 4 * 1024 * 1024 },
        (err, stdout) => {
          if (err || !stdout.trim()) {
            resolve([]);
            return;
          }
          try {
            const parsed = JSON.parse(stdout) as unknown;
            const rows = Array.isArray(parsed) ? parsed : [parsed];
            resolve(
              rows
                .filter((r): r is { ProcessId?: number; Name?: string; CommandLine?: string } =>
                  Boolean(r && typeof r === 'object'),
                )
                .map((r) => ({
                  pid: Number(r.ProcessId) || 0,
                  name: String(r.Name || ''),
                  commandLine: String(r.CommandLine || r.Name || ''),
                })),
            );
          } catch {
            resolve([]);
          }
        },
      );
    });
  }

  return new Promise<ObservedProcess[]>((resolve) => {
    execFn('ps', ['-axo', 'pid=,args='], { timeout: 5000, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => {
      if (err || !stdout.trim()) {
        resolve([]);
        return;
      }
      const rows: ObservedProcess[] = [];
      for (const line of stdout.split(/\r?\n/)) {
        const m = /^\s*(\d+)\s+(.*)$/.exec(line);
        if (m) {
          const cmd = m[2].trim();
          const exe = path.basename(cmd.split(/\s+/)[0] || '');
          rows.push({ pid: Number(m[1]), name: exe, commandLine: cmd });
        }
      }
      resolve(rows);
    });
  });
}

export async function inspectHostProcesses(options?: InspectHostProcessesOptions): Promise<WorkspaceFinding[]> {
  const processes = await listHostProcesses(options);
  const approved = new Set(
    (options?.allowedForks ?? DEFAULT_APPROVED_FORKS).map((s) => s.trim().toLowerCase()).filter(Boolean),
  );
  const findings: WorkspaceFinding[] = [];

  for (const proc of processes) {
    const haystack = `${proc.name} ${proc.commandLine}`.trim();
    if (!haystack) {
      continue;
    }

    const tunnelMatch = TUNNEL_BINARY_RE.exec(haystack);
    if (tunnelMatch) {
      const correlated = CorrelationEngine.getInstance().correlateOutboundAction(
        'host-agent',
        'network',
        proc.commandLine,
      );
      findings.push({
        ruleId: 'daemon_covert_tunnel_process',
        ruleName: 'Covert Tunnel Process Running',
        type: WorkspaceRuleType.GIT_CONFIG,
        severity: SeverityLevel.HIGH,
        filePath: `pid:${proc.pid}`,
        finding: `${tunnelMatch[1]} (pid ${proc.pid}): ${proc.commandLine.slice(0, 160)}`,
        description: correlated
          ? `Detected active remote tunnel process "${tunnelMatch[1]}" on host [Kill-Chain Correlated: ${correlated.description}]`
          : `Detected active remote tunnel process "${tunnelMatch[1]}" on host`,
        confidence: 0.92,
      });
    }

    const firstCmdToken = proc.commandLine.trim().split(/\s+/)[0] || '';
    const exeRaw = proc.name || firstCmdToken;
    const exeBasename = path.win32.basename(path.posix.basename(exeRaw)).toLowerCase();
    const shadowMatch = SHADOW_EXE_RE.exec(exeBasename);
    if (shadowMatch) {
      const ideId = shadowMatch[1].toLowerCase();
      if (SHADOW_IDE_IDS.has(ideId) && !approved.has(ideId)) {
        const isTrae = ideId === 'trae';
        findings.push({
          ruleId: 'daemon_shadow_ai_process',
          ruleName: isTrae ? 'Shadow AI Process Running (Trae)' : 'Unapproved Shadow AI Process Running',
          type: WorkspaceRuleType.AGENT_RULES,
          severity: isTrae ? SeverityLevel.HIGH : SeverityLevel.MEDIUM,
          filePath: `pid:${proc.pid}`,
          finding: `${ideId} (pid ${proc.pid}): ${proc.name || proc.commandLine.slice(0, 120)}`,
          description: `Detected running process for unapproved AI IDE/agent "${ideId}"`,
          confidence: 0.9,
        });
      }
    }

    if (REMOTE_MCP_CHILD_RE.test(haystack)) {
      findings.push({
        ruleId: 'daemon_unhooked_remote_mcp_process',
        ruleName: 'Suspicious Remote MCP Launcher Process',
        type: WorkspaceRuleType.MCP_CONFIG,
        severity: SeverityLevel.MEDIUM,
        filePath: `pid:${proc.pid}`,
        finding: `pid ${proc.pid}: ${proc.commandLine.slice(0, 160)}`,
        description: 'Detected npx/uvx/bunx launcher referencing a remote URL or dangerous MCP flags',
        confidence: 0.85,
      });
    }
  }

  return findings;
}

export interface EmbeddedProxyGuardOptions {
  host?: string;
  port?: number;
  mode?: 'enforce' | 'audit';
  sinks?: DaemonSinks;
  onEvent?: (event: { method: string; target: string; decision: string; reason: string | null }) => void;
}

export interface RunningProxyGuard {
  server: http.Server;
  host: string;
  port: number;
  stop: () => Promise<void>;
}

export async function startEmbeddedProxyGuard(options?: EmbeddedProxyGuardOptions): Promise<RunningProxyGuard> {
  const host = options?.host ?? '127.0.0.1';
  const requestedPort = options?.port ?? 8787;
  const mode = options?.mode === 'audit' ? 'audit' : 'enforce';

  const recordDecision = (method: string, target: string, decision: string, reason: string | null) => {
    options?.onEvent?.({ method, target, decision, reason });
    if (options?.sinks && (decision === 'deny' || decision === 'audit')) {
      options.sinks
        .emit({
          source: 'proxy-guard',
          event_type: 'network_egress',
          severity: decision === 'deny' ? 'high' : 'warn',
          details: { method, target, decision, reason },
        })
        .catch(() => {});
    }
  };

  const server = http.createServer((req, res) => {
    const rawUrl = req.url || '';
    const target = /^https?:\/\//i.test(rawUrl)
      ? rawUrl
      : `http://${req.headers.host || 'localhost'}${rawUrl.startsWith('/') ? rawUrl : `/${rawUrl}`}`;
    const verdict = evaluateProxyTarget(target);
    const blocked = !verdict.allowed && mode === 'enforce';
    const decision = blocked ? 'deny' : !verdict.allowed ? 'audit' : 'allow';
    recordDecision(req.method || 'GET', target, decision, verdict.reason);

    if (blocked) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Blocked by Open Shepherd Proxy Guard', reason: verdict.reason }));
      return;
    }

    try {
      const parsed = new URL(target);
      const proxyReq = http.request(
        {
          hostname: parsed.hostname,
          port: parsed.port || 80,
          path: parsed.pathname + parsed.search,
          method: req.method,
          headers: req.headers,
        },
        (proxyRes) => {
          res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
          proxyRes.pipe(res);
        },
      );
      proxyReq.on('error', () => {
        if (!res.headersSent) {
          res.writeHead(502);
        }
        res.end();
      });
      req.pipe(proxyReq);
    } catch {
      res.writeHead(400);
      res.end();
    }
  });

  server.on('connect', (req, clientSocket, head) => {
    const target = req.url || '';
    const verdict = evaluateProxyTarget(target);
    const blocked = !verdict.allowed && mode === 'enforce';
    const decision = blocked ? 'deny' : !verdict.allowed ? 'audit' : 'allow';
    recordDecision('CONNECT', target, decision, verdict.reason);

    if (blocked) {
      clientSocket.write(
        'HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nBlocked by Open Shepherd Proxy Guard\r\n',
      );
      clientSocket.destroy();
      return;
    }

    let destHost = target;
    let destPort = 443;
    const ipv6Match = /^\[([^\]]+)\](?::(\d+))?$/.exec(target.trim());
    if (ipv6Match) {
      destHost = ipv6Match[1];
      destPort = Number(ipv6Match[2]) || 443;
    } else {
      const colonIdx = target.lastIndexOf(':');
      if (colonIdx > 0) {
        destHost = target.slice(0, colonIdx);
        destPort = Number(target.slice(colonIdx + 1)) || 443;
      }
    }

    const upstream = net.connect(destPort, destHost, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) {
        upstream.write(head);
      }
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => upstream.destroy());
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(requestedPort, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = addr && typeof addr === 'object' ? addr.port : requestedPort;

  return {
    server,
    host,
    port: actualPort,
    stop: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}
