/**
 * Open-Shepherd Continuous Host Daemon Runner
 *
 * Watches IDE/AI configs, extensions, transcripts, Downloads, and processes
 * with zero VS Code installation required.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { auditInstalledExtensions } from '../cli/extension-audit';
import { HeadlessWorkspaceScanner } from '../cli/headless-scanner';
import { WorkspaceFinding } from '../detection/workspace-rule-types';
import { SeverityLevel } from '../lib/events/sec-events';
import { HostConfig, loadHostConfig, ServiceTier } from './host-config';
import { IpcCollectorServer } from './ipc-collector';
import { inspectHostProcesses, RunningProxyGuard, startEmbeddedProxyGuard } from './process-proxy-guard';
import { enumerateUserHomes } from './service-manager';
import { DaemonSinks } from './sinks';

export interface DaemonSweepResult {
  findings: WorkspaceFinding[];
  newFindingsCount: number;
  scannedHomes: string[];
}

export class OpenShepherdDaemon {
  private readonly sinks: DaemonSinks;
  private readonly scanner = new HeadlessWorkspaceScanner();
  private activeFingerprints = new Set<string>();
  private sweepInFlight: Promise<DaemonSweepResult> | null = null;
  private ipcServer: IpcCollectorServer | null = null;
  private proxyGuard: RunningProxyGuard | null = null;
  private watchers: fs.FSWatcher[] = [];
  private scanTimer: NodeJS.Timeout | null = null;
  private processTimer: NodeJS.Timeout | null = null;
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private debounceTimer: NodeJS.Timeout | null = null;
  private running = false;

  constructor(
    public readonly config: HostConfig,
    private readonly options?: {
      usersRoot?: string;
      currentHome?: string;
      platform?: NodeJS.Platform;
      offlineExtensions?: boolean;
    },
  ) {
    this.sinks = new DaemonSinks({
      config: {
        logPath: config.logPath,
        webhookUrl: config.webhookUrl,
        syslogEndpoint: config.syslogEndpoint,
        windowsEventLog: config.windowsEventLog,
        desktopToast: config.desktopToast,
        tier: config.tier,
      },
      platform: options?.platform,
    });
  }

  private mapSeverity(sev: SeverityLevel): 'info' | 'warn' | 'high' {
    if (sev === SeverityLevel.HIGH) {
      return 'high';
    }
    if (sev === SeverityLevel.MEDIUM) {
      return 'warn';
    }
    return 'info';
  }

  private async emitNewFindings(findings: WorkspaceFinding[], fullSweep = true): Promise<number> {
    let emitted = 0;
    const nextActive = fullSweep ? new Set<string>() : new Set(this.activeFingerprints);
    for (const f of findings) {
      const fingerprint = `${f.ruleId}::${f.filePath}::${f.finding}`;
      nextActive.add(fingerprint);
      if (this.activeFingerprints.has(fingerprint)) {
        continue;
      }
      emitted++;
      await this.sinks.emit({
        source: 'daemon',
        event_type: f.ruleId,
        severity: this.mapSeverity(f.severity),
        details: {
          ruleName: f.ruleName,
          type: f.type,
          filePath: f.filePath,
          finding: f.finding,
          description: f.description,
          confidence: f.confidence,
        },
      });
    }
    this.activeFingerprints = nextActive;
    return emitted;
  }

  async runSweep(): Promise<DaemonSweepResult> {
    if (this.sweepInFlight) {
      return this.sweepInFlight;
    }
    this.sweepInFlight = this.executeSweep().finally(() => {
      this.sweepInFlight = null;
    });
    return this.sweepInFlight;
  }

  private async executeSweep(): Promise<DaemonSweepResult> {
    const platform = this.options?.platform ?? process.platform;
    const currentHome = this.options?.currentHome ?? os.homedir();
    const scannedHomes = enumerateUserHomes(this.config.tier, platform, this.options?.usersRoot, currentHome);
    const findings: WorkspaceFinding[] = [];
    const multiHome = scannedHomes.length > 1 || this.config.tier === 'system';

    for (const homeDir of scannedHomes) {
      const stateFilePath = multiHome
        ? path.join(
            path.dirname(this.config.stateFilePath),
            `state-${crypto.createHash('sha256').update(homeDir).digest('hex').slice(0, 12)}.json`,
          )
        : this.config.stateFilePath;

      findings.push(
        ...this.scanner.scanGlobalConfigs(homeDir, {
          targetIdes: this.config.targetIdes,
          includeTranscripts: this.config.includeTranscripts,
          includeShadowAi: this.config.includeShadowAi,
          includeDownloads: true,
          includeTunnels: true,
        }),
      );
      findings.push(
        ...(await auditInstalledExtensions({
          homeDir,
          targetIdes: this.config.targetIdes,
          stateFilePath,
          offline: this.options?.offlineExtensions ?? true,
        })),
      );
    }

    for (const rootDir of this.config.watchedRoots) {
      if (fs.existsSync(rootDir)) {
        findings.push(...this.scanner.scanDirectory(rootDir, { includeShadowAi: this.config.includeShadowAi }));
      }
    }

    if (this.config.inspectProcesses) {
      findings.push(...(await inspectHostProcesses({ platform, allowedForks: this.config.allowedForks })));
    }

    const newFindingsCount = await this.emitNewFindings(findings, true);
    return { findings, newFindingsCount, scannedHomes };
  }

  async start(): Promise<void> {
    if (this.running) {
      return;
    }
    this.running = true;

    if (this.config.ipc.enabled) {
      this.ipcServer = new IpcCollectorServer(this.config.ipc.path, this.sinks);
      await this.ipcServer.start();
    }

    if (this.config.proxyGuard.enabled) {
      this.proxyGuard = await startEmbeddedProxyGuard({
        host: this.config.proxyGuard.host,
        port: this.config.proxyGuard.port,
        mode: this.config.proxyGuard.mode,
        sinks: this.sinks,
      });
    }

    await this.runSweep();
    await this.sinks.emitHeartbeat({ status: 'started' });

    this.setupWatchers();

    // Keep scanTimer referenced so default --user daemon stays alive until stop() / SIGINT
    this.scanTimer = setInterval(() => {
      this.runSweep().catch(() => {});
    }, this.config.scanIntervalMs);

    this.processTimer = setInterval(() => {
      if (!this.config.inspectProcesses) {
        return;
      }
      inspectHostProcesses({ platform: this.options?.platform, allowedForks: this.config.allowedForks })
        .then((procFindings) => this.emitNewFindings(procFindings, false))
        .catch(() => {});
    }, this.config.processScanIntervalMs);
    this.processTimer.unref?.();

    this.heartbeatTimer = setInterval(() => {
      this.sinks.emitHeartbeat({ status: 'running' }).catch(() => {});
    }, this.config.heartbeatIntervalMs);
    this.heartbeatTimer.unref?.();
  }

  isRunning(): boolean {
    return this.running;
  }

  private setupWatchers(): void {
    const platform = this.options?.platform ?? process.platform;
    const currentHome = this.options?.currentHome ?? os.homedir();
    const homes = enumerateUserHomes(this.config.tier, platform, this.options?.usersRoot, currentHome);
    const watchTargets = new Set<string>(this.config.watchedRoots);

    for (const h of homes) {
      for (const rel of [
        '.claude',
        '.cursor',
        '.codex',
        '.gemini',
        path.join('.config', 'opencode'),
        path.join('.config', 'zed'),
        path.join('AppData', 'Roaming', 'Zed'),
        path.join('AppData', 'Local', 'Microsoft', 'VisualStudio'),
        path.join('.vscode', 'extensions'),
        path.join('.vscode-oss', 'extensions'),
        path.join('.cursor', 'extensions'),
        'Downloads',
      ]) {
        const candidate = path.join(h, rel);
        if (fs.existsSync(candidate)) {
          watchTargets.add(candidate);
        }
      }
    }

    for (const target of watchTargets) {
      const onFsChange = () => {
        if (this.debounceTimer) {
          clearTimeout(this.debounceTimer);
        }
        this.debounceTimer = setTimeout(() => {
          this.runSweep().catch(() => {});
        }, 500);
        this.debounceTimer.unref?.();
      };
      try {
        const watcher = fs.watch(target, { recursive: true, persistent: false }, onFsChange);
        watcher.on('error', () => {});
        this.watchers.push(watcher);
      } catch {
        try {
          const watcher = fs.watch(target, { persistent: false }, onFsChange);
          watcher.on('error', () => {});
          this.watchers.push(watcher);
        } catch {
          // Ignore unwatchable dirs
        }
      }
    }
  }

  async stop(): Promise<void> {
    this.running = false;
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
    if (this.scanTimer) {
      clearInterval(this.scanTimer);
      this.scanTimer = null;
    }
    if (this.processTimer) {
      clearInterval(this.processTimer);
      this.processTimer = null;
    }
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    for (const w of this.watchers) {
      try {
        w.close();
      } catch {
        // ignore
      }
    }
    this.watchers = [];
    if (this.proxyGuard) {
      await this.proxyGuard.stop();
      this.proxyGuard = null;
    }
    if (this.ipcServer) {
      await this.ipcServer.stop();
      this.ipcServer = null;
    }
  }
}

export async function runDaemonCommand(
  args: string[],
  io: { stdout: (s: string) => void; stderr: (s: string) => void; homeDir?: string },
): Promise<number> {
  if (args.includes('--help') || args.includes('-h')) {
    io.stdout('Usage: open-shepherd daemon [--once] [--system|--user] [--config <path>] [--proxy]');
    return 0;
  }

  let once = false;
  let tier: ServiceTier = 'user';
  let configPath: string | undefined;
  let enableProxy = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--once') {
      once = true;
    } else if (arg === '--system') {
      tier = 'system';
    } else if (arg === '--user') {
      tier = 'user';
    } else if (arg === '--proxy') {
      enableProxy = true;
    } else if (arg === '--config') {
      const next = args[++i];
      if (!next) {
        io.stderr('Missing value for --config');
        return 2;
      }
      configPath = next;
    } else {
      io.stderr(`Unknown option "${arg}" for daemon command`);
      return 2;
    }
  }

  const config = loadHostConfig({ configPath, tier, homeDir: io.homeDir });
  if (enableProxy) {
    config.proxyGuard.enabled = true;
  }

  const daemon = new OpenShepherdDaemon(config, { currentHome: io.homeDir });
  if (once) {
    const result = await daemon.runSweep();
    io.stdout(
      JSON.stringify({
        scannedHomes: result.scannedHomes,
        findingsCount: result.findings.length,
        newFindingsCount: result.newFindingsCount,
        logPath: config.logPath,
      }),
    );
    return result.findings.some((f) => f.severity === SeverityLevel.HIGH) ? 1 : 0;
  }

  await daemon.start();
  io.stdout(`Open-Shepherd daemon running (${config.tier} tier, log=${config.logPath})`);

  await new Promise<void>((resolve) => {
    const shutdown = () => {
      daemon
        .stop()
        .catch(() => {})
        .finally(() => resolve());
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}
