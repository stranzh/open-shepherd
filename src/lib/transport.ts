import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { appendChainedEvent } from '../daemon/hash-chain-log';

// Capture unpatched fetch at load time so emitEvent never re-enters hooks.
const rawFetch = typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null;

export type ShepherdEventSource = 'vscode' | 'neovim' | 'agent-hook' | 'zed' | 'daemon' | 'proxy-guard' | 'cli';

export interface ShepherdEvent {
  timestamp: string;
  source: ShepherdEventSource;
  ide_app?: string;
  event_type: string;
  severity: 'info' | 'warn' | 'high' | 'critical';
  seq?: number | null;
  prev_sha256?: string | null;
  details: Record<string, unknown>;
}

const DEFAULT_LOG_PATH = path.join(os.homedir(), '.open-shepherd', 'events.jsonl');

function sendToIpcBestEffort(ipcPath: string, payloadLine: string): boolean {
  try {
    const socket = net.createConnection(ipcPath);
    socket.setTimeout(300);
    socket.on('connect', () => {
      socket.end(payloadLine);
    });
    socket.on('timeout', () => socket.destroy());
    socket.on('error', () => socket.destroy());
    return true;
  } catch {
    return false;
  }
}

export function emitEvent(
  event: Omit<ShepherdEvent, 'timestamp'>,
  options?: { logPath?: string; webhookUrl?: string; ipcPath?: string },
): void {
  const payload: ShepherdEvent = { timestamp: new Date().toISOString(), ...event };
  const line = JSON.stringify(payload) + '\n';

  const ipcPath = options?.ipcPath || process.env.OPEN_SHEPHERD_IPC_PATH;
  if (ipcPath) {
    sendToIpcBestEffort(ipcPath, line);
  }

  const logPath = options?.logPath || process.env.OPEN_SHEPHERD_LOG || DEFAULT_LOG_PATH;
  try {
    appendChainedEvent(logPath, payload as unknown as Record<string, unknown>);
  } catch {
    // Best-effort local logging; never crash the IDE host.
  }

  const webhookUrl = options?.webhookUrl || process.env.OPEN_SHEPHERD_WEBHOOK;
  if (webhookUrl && rawFetch) {
    rawFetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(2000),
    }).catch(() => {});
  }
}
