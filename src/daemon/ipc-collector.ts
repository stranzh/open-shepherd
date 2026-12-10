/**
 * Privileged IPC Log Collector Server & Client
 *
 * Accepts NDJSON events over a Windows Named Pipe (\\.\pipe\open-shepherd)
 * or Unix domain socket, strips untrusted chain fields, and appends them
 * through DaemonSinks into the tamper-protected log.
 */

import * as fs from 'fs';
import * as net from 'net';
import * as path from 'path';
import { ShepherdEvent, ShepherdEventSource } from '../lib/transport';
import { CorrelationEngine } from '../monitor/analysis/correlation-engine';
import { DaemonSinks } from './sinks';

const MAX_IPC_LINE_BYTES = 256 * 1024;
const VALID_SOURCES = new Set<ShepherdEventSource>([
  'vscode',
  'neovim',
  'agent-hook',
  'zed',
  'daemon',
  'proxy-guard',
  'cli',
]);
const VALID_SEVERITIES = new Set(['info', 'warn', 'high', 'critical']);

export class IpcCollectorServer {
  private server: net.Server | null = null;
  private sockets = new Set<net.Socket>();
  private queue: Promise<void> = Promise.resolve();

  constructor(
    private readonly ipcPath: string,
    private readonly sinks: DaemonSinks,
  ) {}

  async start(): Promise<void> {
    if (this.server) {
      return;
    }

    if (!this.ipcPath.startsWith('\\\\.\\pipe\\')) {
      fs.mkdirSync(path.dirname(this.ipcPath), { recursive: true, mode: 0o755 });
      if (fs.existsSync(this.ipcPath)) {
        try {
          fs.unlinkSync(this.ipcPath);
        } catch {
          // ignore
        }
      }
    }

    const server = net.createServer((socket) => {
      this.sockets.add(socket);
      socket.once('close', () => this.sockets.delete(socket));
      let buffer = '';
      socket.setEncoding('utf8');
      socket.setTimeout(5000);
      socket.on('timeout', () => socket.destroy());

      const processLine = (rawLine: string) => {
        const trimmed = rawLine.trim();
        if (!trimmed) {
          return;
        }
        let parsed: Record<string, unknown>;
        try {
          const obj = JSON.parse(trimmed) as unknown;
          if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
            return;
          }
          parsed = obj as Record<string, unknown>;
        } catch {
          return;
        }

        const source: ShepherdEventSource = VALID_SOURCES.has(parsed.source as ShepherdEventSource)
          ? (parsed.source as ShepherdEventSource)
          : 'agent-hook';
        const severity = VALID_SEVERITIES.has(String(parsed.severity))
          ? (String(parsed.severity) as ShepherdEvent['severity'])
          : 'warn';
        const eventType = typeof parsed.event_type === 'string' && parsed.event_type ? parsed.event_type : 'ipc_event';
        const details =
          parsed.details && typeof parsed.details === 'object' && !Array.isArray(parsed.details)
            ? (parsed.details as Record<string, unknown>)
            : {};

        if (
          (severity === 'high' || severity === 'critical') &&
          typeof details.reason === 'string' &&
          /(?:sensitive|credential|\.ssh|\.env|\.aws|key)/i.test(details.reason)
        ) {
          CorrelationEngine.getInstance().recordSensitiveAccess(
            String(parsed.ide_app || source),
            'fs_sensitive_read',
            details.reason,
          );
        }

        this.queue = this.queue
          .then(() =>
            this.sinks.emit({
              source,
              ide_app: typeof parsed.ide_app === 'string' ? parsed.ide_app : undefined,
              event_type: eventType,
              severity,
              details,
            }),
          )
          .then(() => undefined)
          .catch(() => {});
      };

      socket.on('data', (chunk: string) => {
        if (buffer.length + chunk.length > MAX_IPC_LINE_BYTES) {
          socket.destroy();
          return;
        }
        buffer += chunk;
        let idx = buffer.indexOf('\n');
        while (idx !== -1) {
          const line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 1);
          processLine(line);
          idx = buffer.indexOf('\n');
        }
      });

      socket.on('end', () => {
        if (buffer.trim()) {
          processLine(buffer);
          buffer = '';
        }
      });

      socket.on('error', () => {
        // Ignore client socket disconnects
      });
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.ipcPath, () => {
        server.removeListener('error', reject);
        if (!this.ipcPath.startsWith('\\\\.\\pipe\\')) {
          try {
            fs.chmodSync(this.ipcPath, 0o666);
          } catch {
            // ignore chmod failure
          }
        }
        resolve();
      });
    });

    this.server = server;
  }

  async flush(): Promise<void> {
    await this.queue;
  }

  async stop(): Promise<void> {
    await this.queue;
    if (!this.server) {
      return;
    }
    const srv = this.server;
    this.server = null;
    for (const sock of this.sockets) {
      sock.destroy();
    }
    this.sockets.clear();
    await new Promise<void>((resolve) => {
      srv.close(() => resolve());
    });
    if (!this.ipcPath.startsWith('\\\\.\\pipe\\') && fs.existsSync(this.ipcPath)) {
      try {
        fs.unlinkSync(this.ipcPath);
      } catch {
        // ignore
      }
    }
  }
}

export async function sendEventToIpc(
  ipcPath: string,
  event: Omit<ShepherdEvent, 'timestamp'> & { timestamp?: string },
  timeoutMs = 1000,
): Promise<boolean> {
  const payload = { timestamp: event.timestamp || new Date().toISOString(), ...event };
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const finish = (ok: boolean) => {
      if (!settled) {
        settled = true;
        resolve(ok);
      }
    };

    try {
      const socket = net.createConnection(ipcPath);
      socket.setTimeout(timeoutMs);
      socket.on('connect', () => {
        socket.end(JSON.stringify(payload) + '\n', () => finish(true));
      });
      socket.on('timeout', () => {
        socket.destroy();
        finish(false);
      });
      socket.on('error', () => {
        socket.destroy();
        finish(false);
      });
    } catch {
      finish(false);
    }
  });
}
