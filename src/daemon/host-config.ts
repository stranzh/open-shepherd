/**
 * Unified Host Configuration for Open-Shepherd CLI, Daemon, and Spokes.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { DEFAULT_APPROVED_FORKS } from '../detection/ide-registry';

export type ServiceTier = 'system' | 'user';
export type PolicyMode = 'strict' | 'balanced' | 'audit-only';

export interface HostConfig {
  tier: ServiceTier;
  policyMode: PolicyMode;
  watchedRoots: string[];
  targetIdes?: string[];
  includeTranscripts: boolean;
  includeShadowAi: boolean;
  inspectProcesses: boolean;
  allowedForks: string[];
  scanIntervalMs: number;
  processScanIntervalMs: number;
  heartbeatIntervalMs: number;
  logPath: string;
  stateFilePath: string;
  webhookUrl?: string;
  syslogEndpoint?: string;
  windowsEventLog: boolean;
  desktopToast: boolean;
  ipc: { enabled: boolean; path: string };
  proxyGuard: { enabled: boolean; host: string; port: number; mode: 'enforce' | 'audit' };
}

export function resolveDefaultConfigPath(
  tier: ServiceTier = 'user',
  platform: NodeJS.Platform = process.platform,
  homeDir: string = os.homedir(),
): string {
  if (tier === 'system') {
    if (platform === 'win32') {
      return path.win32.join('C:\\ProgramData', 'OpenShepherd', 'config.json');
    }
    return '/etc/open-shepherd/config.json';
  }
  return path.join(homeDir, '.open-shepherd', 'config.json');
}

export function resolveDefaultLogPath(
  tier: ServiceTier = 'user',
  platform: NodeJS.Platform = process.platform,
  homeDir: string = os.homedir(),
): string {
  if (tier === 'system') {
    if (platform === 'win32') {
      return path.win32.join('C:\\ProgramData', 'OpenShepherd', 'logs', 'events.jsonl');
    }
    return '/var/log/open-shepherd/events.jsonl';
  }
  return path.join(homeDir, '.open-shepherd', 'events.jsonl');
}

export function resolveDefaultIpcPath(
  tier: ServiceTier = 'user',
  platform: NodeJS.Platform = process.platform,
  homeDir: string = os.homedir(),
): string {
  if (platform === 'win32') {
    return '\\\\.\\pipe\\open-shepherd';
  }
  if (tier === 'system') {
    return '/var/run/open-shepherd.sock';
  }
  return path.join(homeDir, '.open-shepherd', 'run', 'open-shepherd.sock');
}

export function loadHostConfig(options?: {
  configPath?: string;
  tier?: ServiceTier;
  platform?: NodeJS.Platform;
  homeDir?: string;
}): HostConfig {
  const platform = options?.platform ?? process.platform;
  const homeDir = options?.homeDir ?? os.homedir();
  const tier = options?.tier ?? 'user';
  const configPath = options?.configPath ?? resolveDefaultConfigPath(tier, platform, homeDir);

  let raw: Partial<HostConfig> & { ipc?: Partial<HostConfig['ipc']>; proxyGuard?: Partial<HostConfig['proxyGuard']> } =
    {};
  try {
    if (fs.existsSync(configPath)) {
      const parsed = JSON.parse(fs.readFileSync(configPath, 'utf8')) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        raw = parsed as typeof raw;
      }
    }
  } catch {
    // Fallback to safe defaults if config is unreadable or malformed
  }

  const effectiveTier: ServiceTier = raw.tier === 'system' || raw.tier === 'user' ? raw.tier : tier;
  const envAllowedForks = process.env.OPEN_SHEPHERD_ALLOWED_FORKS
    ? process.env.OPEN_SHEPHERD_ALLOWED_FORKS.split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
    : undefined;

  return {
    tier: effectiveTier,
    policyMode:
      raw.policyMode === 'strict' || raw.policyMode === 'balanced' || raw.policyMode === 'audit-only'
        ? raw.policyMode
        : 'balanced',
    watchedRoots: Array.isArray(raw.watchedRoots) ? raw.watchedRoots.filter((x) => typeof x === 'string') : [],
    targetIdes: Array.isArray(raw.targetIdes) ? raw.targetIdes.filter((x) => typeof x === 'string') : undefined,
    includeTranscripts: raw.includeTranscripts ?? true,
    includeShadowAi: raw.includeShadowAi ?? true,
    inspectProcesses: raw.inspectProcesses ?? true,
    allowedForks: Array.isArray(raw.allowedForks)
      ? raw.allowedForks.map((s) => String(s).trim().toLowerCase()).filter(Boolean)
      : (envAllowedForks ?? [...DEFAULT_APPROVED_FORKS]),
    scanIntervalMs: typeof raw.scanIntervalMs === 'number' && raw.scanIntervalMs >= 1000 ? raw.scanIntervalMs : 60_000,
    processScanIntervalMs:
      typeof raw.processScanIntervalMs === 'number' && raw.processScanIntervalMs >= 1000
        ? raw.processScanIntervalMs
        : 30_000,
    heartbeatIntervalMs:
      typeof raw.heartbeatIntervalMs === 'number' && raw.heartbeatIntervalMs >= 1000
        ? raw.heartbeatIntervalMs
        : 300_000,
    logPath:
      typeof raw.logPath === 'string' && raw.logPath.length > 0
        ? raw.logPath
        : process.env.OPEN_SHEPHERD_LOG || resolveDefaultLogPath(effectiveTier, platform, homeDir),
    stateFilePath:
      typeof raw.stateFilePath === 'string' && raw.stateFilePath.length > 0
        ? raw.stateFilePath
        : path.join(homeDir, '.open-shepherd', 'state.json'),
    webhookUrl:
      typeof raw.webhookUrl === 'string' && raw.webhookUrl.length > 0
        ? raw.webhookUrl
        : process.env.OPEN_SHEPHERD_WEBHOOK,
    syslogEndpoint:
      typeof raw.syslogEndpoint === 'string' && raw.syslogEndpoint.length > 0 ? raw.syslogEndpoint : undefined,
    windowsEventLog: raw.windowsEventLog ?? platform === 'win32',
    desktopToast: raw.desktopToast ?? false,
    ipc: {
      enabled: raw.ipc?.enabled ?? effectiveTier === 'system',
      path:
        typeof raw.ipc?.path === 'string' && raw.ipc.path.length > 0
          ? raw.ipc.path
          : process.env.OPEN_SHEPHERD_IPC_PATH || resolveDefaultIpcPath(effectiveTier, platform, homeDir),
    },
    proxyGuard: {
      enabled: raw.proxyGuard?.enabled ?? false,
      host: raw.proxyGuard?.host || process.env.OPEN_SHEPHERD_PROXY_HOST || '127.0.0.1',
      port:
        typeof raw.proxyGuard?.port === 'number'
          ? raw.proxyGuard.port
          : Number(process.env.OPEN_SHEPHERD_PROXY_PORT || 8787),
      mode: raw.proxyGuard?.mode === 'audit' || process.env.OPEN_SHEPHERD_MODE === 'audit' ? 'audit' : 'enforce',
    },
  };
}
