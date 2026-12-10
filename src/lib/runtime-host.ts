/**
 * Zero-vscode runtime host abstractions for Open-Shepherd.
 *
 * Allows supply-chain analyzers and services to run identically inside both
 * the VS Code / VSCodium Extension Host and standalone Node.js CLI / Daemon processes.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { SecurityEvent } from './events/sec-events';

export interface ExtensionPackageJSON {
  name?: string;
  description?: string;
  publisher?: string;
  version?: string;
  category?: string;
  repository?: string | { url?: string };
  homepage?: string;
  activationEvents?: string[];
  contributes?: { commands?: { command: string; title?: string; when?: string }[] };
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  main?: string;
  [key: string]: unknown;
}

export interface ExtensionDescriptor {
  id: string;
  displayName: string;
  isActive: boolean;
  isBuiltIn: boolean;
  extensionPath: string;
  packageJSON?: ExtensionPackageJSON;
  extensionKind?: number;
  ide?: string;
}

export interface StateStore {
  get<T>(key: string): T | undefined;
  update(key: string, value: unknown): Promise<void>;
}

export class MemoryStateStore implements StateStore {
  private readonly store = new Map<string, unknown>();

  constructor(initial?: Record<string, unknown>) {
    if (initial) {
      for (const [k, v] of Object.entries(initial)) {
        this.store.set(k, v);
      }
    }
  }

  get<T>(key: string): T | undefined {
    return this.store.get(key) as T | undefined;
  }

  async update(key: string, value: unknown): Promise<void> {
    this.store.set(key, value);
  }
}

export class FileStateStore implements StateStore {
  private readonly filePath: string;
  private loaded = false;
  private data: Record<string, unknown> = {};

  constructor(filePath?: string) {
    this.filePath = filePath || path.join(os.homedir(), '.open-shepherd', 'state.json');
  }

  private ensureLoaded(): void {
    if (this.loaded) {
      return;
    }
    this.loaded = true;
    try {
      if (fs.existsSync(this.filePath)) {
        const raw = fs.readFileSync(this.filePath, 'utf8');
        const parsed = JSON.parse(raw) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          this.data = parsed as Record<string, unknown>;
        }
      }
    } catch {
      this.data = {};
    }
  }

  get<T>(key: string): T | undefined {
    this.ensureLoaded();
    return this.data[key] as T | undefined;
  }

  async update(key: string, value: unknown): Promise<void> {
    this.ensureLoaded();
    this.data[key] = value;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.data, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, this.filePath);
  }
}

export function resolveStateStore(contextOrStore?: unknown, fallbackFilePath?: string): StateStore {
  if (contextOrStore && typeof contextOrStore === 'object') {
    const candidate = contextOrStore as {
      globalState?: { get?: unknown; update?: unknown };
      get?: unknown;
      update?: unknown;
    };
    if (
      candidate.globalState &&
      typeof candidate.globalState.get === 'function' &&
      typeof candidate.globalState.update === 'function'
    ) {
      const gs = candidate.globalState as StateStore;
      return {
        get: <T>(key: string) => gs.get<T>(key),
        update: (key: string, value: unknown) => gs.update(key, value),
      };
    }
    if (typeof candidate.get === 'function' && typeof candidate.update === 'function') {
      return candidate as StateStore;
    }
  }
  return new FileStateStore(fallbackFilePath);
}

export interface TelemetryReporter {
  info(message: string): void;
  warn(message: string): void;
  error(message: string, error?: Error): void;
  debug(message: string): void;
  emitSecurityEvent?(event: SecurityEvent): Promise<void>;
}

 
export function tryLoadVscode(): any | null {
  try {
     
    return require('vscode');
  } catch {
    return null;
  }
}

export function createDefaultReporter(): TelemetryReporter {
  const getLogger = (): {
    info: (m: string) => void;
    warn: (m: string) => void;
    error: (m: string, e?: Error) => void;
    debug: (m: string) => void;
  } | null => {
    if (!tryLoadVscode()) {
      return null;
    }
    try {
       
      return (require('./logger') as typeof import('./logger')).Logger;
    } catch {
      return null;
    }
  };

  return {
    info: (message: string) => {
      getLogger()?.info(message);
    },
    warn: (message: string) => {
      getLogger()?.warn(message);
    },
    error: (message: string, error?: Error) => {
      getLogger()?.error(message, error);
    },
    debug: (message: string) => {
      getLogger()?.debug(message);
    },
    emitSecurityEvent: async (event: SecurityEvent): Promise<void> => {
      if (!tryLoadVscode()) {
        return;
      }
      try {
         
        const mod = require('./services/ide-status-service') as typeof import('./services/ide-status-service');
        await mod.IDEStatusService.emitSecurityEvent(event);
      } catch {
        // Ignore when IDEStatusService is unavailable
      }
    },
  };
}

export function getDefaultUserExtensions(): ExtensionDescriptor[] {
  if (!tryLoadVscode()) {
    return [];
  }
  try {
     
    const mod = require('./extensions') as typeof import('./extensions');
    return mod.ExtensionsRepository.getInstance().getUserExtensions();
  } catch {
    return [];
  }
}

export function getVscodeAutoUpdateSetting(): unknown {
  const vs = tryLoadVscode();
  if (!vs?.workspace?.getConfiguration) {
    return undefined;
  }
  try {
    return vs.workspace.getConfiguration('extensions').get('autoUpdate');
  } catch {
    return undefined;
  }
}

export function detectHostIdeApp(appName?: string): string {
  const raw = (appName ?? tryLoadVscode()?.env?.appName ?? '').toString().trim().toLowerCase();
  if (!raw) {
    return 'vscode';
  }
  if (raw.includes('vscodium') || raw.includes('codium')) {
    return 'vscodium';
  }
  if (raw.includes('cursor')) {
    return 'cursor';
  }
  if (raw.includes('windsurf')) {
    return 'windsurf';
  }
  if (raw.includes('antigravity')) {
    return 'antigravity';
  }
  if (raw.includes('kiro')) {
    return 'kiro';
  }
  if (raw.includes('trae')) {
    return 'trae';
  }
  if (raw.includes('qoder')) {
    return 'qoder';
  }
  if (raw.includes('zed')) {
    return 'zed';
  }
  if (raw.includes('visual studio code') || raw.includes('code - oss') || raw.includes('vscode')) {
    return 'vscode';
  }
  return 'vscode';
}
