/**
 * Unified Telemetry & Alert Sinks for Open-Shepherd Host Daemon:
 * Hash-chained JSONL, HTTP Webhook, RFC 5424 Syslog, Windows Event Log, and Desktop Toast.
 */

import { execFile } from 'child_process';
import * as os from 'os';
import { sendSyslogPayload } from '../lib/services/syslog-transport';
import { ShepherdEvent } from '../lib/transport';
import { appendChainedEvent } from './hash-chain-log';
import { HostConfig } from './host-config';

export type ExecFileFn = (
  file: string,
  args: string[],
  options: { timeout?: number; env?: NodeJS.ProcessEnv },
  cb: (err: Error | null) => void,
) => void;

export interface DaemonSinksOptions {
  config: Pick<HostConfig, 'logPath' | 'webhookUrl' | 'syslogEndpoint' | 'windowsEventLog' | 'desktopToast' | 'tier'>;
  platform?: NodeJS.Platform;
  fetchFn?: typeof fetch;
  execFileFn?: ExecFileFn;
}

const defaultExecFileFn: ExecFileFn = (file, args, options, cb) => {
  execFile(file, args, options, (err) => cb(err));
};

function sanitizeSingleLine(raw: string, maxLen = 400): string {
  return raw.replace(/[\r\n\t]+/g, ' ').slice(0, maxLen);
}

export class DaemonSinks {
  private readonly platform: NodeJS.Platform;
  private readonly fetchFn: typeof fetch | null;
  private readonly execFileFn: ExecFileFn;

  constructor(private readonly options: DaemonSinksOptions) {
    this.platform = options.platform ?? process.platform;
    this.fetchFn =
      options.fetchFn ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null);
    this.execFileFn = options.execFileFn ?? defaultExecFileFn;
  }

  async emit(eventInput: Omit<ShepherdEvent, 'timestamp'> & { timestamp?: string }): Promise<ShepherdEvent> {
    const baseEvent: ShepherdEvent = {
      timestamp: eventInput.timestamp || new Date().toISOString(),
      source: eventInput.source,
      ...(eventInput.ide_app ? { ide_app: eventInput.ide_app } : {}),
      event_type: eventInput.event_type,
      severity: eventInput.severity,
      details: eventInput.details || {},
    };

    const chained = appendChainedEvent(this.options.config.logPath, baseEvent as unknown as Record<string, unknown>);
    const stored = chained as unknown as ShepherdEvent;

    const asyncDispatches: Promise<unknown>[] = [];
    if (this.options.config.webhookUrl && this.fetchFn) {
      asyncDispatches.push(
        this.fetchFn(this.options.config.webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(stored),
          redirect: 'error',
          signal: AbortSignal.timeout(2000),
        }).catch(() => {}),
      );
    }

    if (this.options.config.syslogEndpoint) {
      asyncDispatches.push(
        sendSyslogPayload(this.options.config.syslogEndpoint, [JSON.stringify(stored)]).catch(() => {}),
      );
    }

    if (asyncDispatches.length > 0) {
      await Promise.allSettled(asyncDispatches);
    }

    if (this.options.config.windowsEventLog && this.platform === 'win32') {
      this.writeWindowsEventLog(stored);
    }

    if (this.options.config.desktopToast && (stored.severity === 'high' || stored.severity === 'critical')) {
      this.sendDesktopToast(stored);
    }

    return stored;
  }

  async emitHeartbeat(extraDetails?: Record<string, unknown>): Promise<ShepherdEvent> {
    return this.emit({
      source: 'daemon',
      event_type: 'daemon_heartbeat',
      severity: 'info',
      details: { tier: this.options.config.tier, hostname: os.hostname(), pid: process.pid, ...extraDetails },
    });
  }

  private writeWindowsEventLog(event: ShepherdEvent): void {
    const winType =
      event.severity === 'high' || event.severity === 'critical'
        ? 'ERROR'
        : event.severity === 'warn'
          ? 'WARNING'
          : 'INFORMATION';
    const eventId = winType === 'ERROR' ? '200' : winType === 'WARNING' ? '100' : '1000';
    const summary = sanitizeSingleLine(
      `Open-Shepherd [${event.severity.toUpperCase()}] ${event.event_type} (${event.source}): ${JSON.stringify(event.details)}`,
    );

    try {
      this.execFileFn(
        'eventcreate.exe',
        ['/L', 'APPLICATION', '/SO', 'OpenShepherd', '/T', winType, '/ID', eventId, '/D', summary],
        { timeout: 3000 },
        () => {},
      );
    } catch {
      // Best-effort OS logging
    }
  }

  private sendDesktopToast(event: ShepherdEvent): void {
    const title = sanitizeSingleLine(`Open-Shepherd ${event.severity.toUpperCase()}: ${event.event_type}`, 80);
    const body = sanitizeSingleLine(
      String(event.details?.finding || event.details?.reason || event.details?.rule || event.event_type),
      180,
    );

    try {
      if (this.platform === 'win32') {
        const psScript = [
          '[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null;',
          `$xml = New-Object Windows.Data.Xml.Dom.XmlDocument;`,
          `$xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>' + [Security.SecurityElement]::Escape($env:OS_TOAST_TITLE) + '</text><text>' + [Security.SecurityElement]::Escape($env:OS_TOAST_BODY) + '</text></binding></visual></toast>');`,
          `$toast = [Windows.UI.Notifications.ToastNotification]::new($xml);`,
          `[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('OpenShepherd').Show($toast);`,
        ].join(' ');
        this.execFileFn(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', psScript],
          { timeout: 3000, env: { ...process.env, OS_TOAST_TITLE: title, OS_TOAST_BODY: body } },
          () => {},
        );
      } else if (this.platform === 'darwin') {
        const escapedTitle = title.replace(/["\\]/g, '');
        const escapedBody = body.replace(/["\\]/g, '');
        this.execFileFn(
          'osascript',
          ['-e', `display notification "${escapedBody}" with title "${escapedTitle}"`],
          { timeout: 3000 },
          () => {},
        );
      } else {
        this.execFileFn('notify-send', ['--urgency=critical', title, body], { timeout: 3000 }, () => {});
      }
    } catch {
      // Best-effort notification
    }
  }
}
