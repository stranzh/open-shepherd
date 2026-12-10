/**
 * Extension Integrity Service - Computes SHA-256 digests of installed extensions'
 * manifest and entrypoint files to detect silent tampering or integrity drift.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { ExtensionInfo } from '../events/ext-events';
import { IntegrityRuleType, SecurityEvent, SeverityLevel } from '../events/sec-events';
import { ExecEvent } from '../events/process-events';
import {
  createDefaultReporter,
  ExtensionDescriptor,
  getDefaultUserExtensions,
  resolveStateStore,
  StateStore,
  TelemetryReporter,
} from '../runtime-host';

interface IntegrityRecord {
  sha256: string;
  recordedAt: number;
}

export interface ExtensionIntegrityServiceOptions {
  stateStore?: StateStore;
  stateFilePath?: string;
  reporter?: TelemetryReporter;
  extensionsProvider?: () => ExtensionDescriptor[];
  nowFn?: () => number;
}

const MAX_ZED_WASM_BYTES = 10 * 1024 * 1024;

export class ExtensionIntegrityService {
  private static _instance: ExtensionIntegrityService;
  private static readonly STORAGE_KEY = 'ide-shepherd.extensionIntegrity';
  private _store: StateStore | null = null;
  private _baselines: Record<string, IntegrityRecord> = {};
  private _driftedIds: Set<string> = new Set();
  private _lastEvents: SecurityEvent[] = [];
  private _reporter: TelemetryReporter;
  private _extensionsProvider: () => ExtensionDescriptor[];
  private _nowFn: () => number;
  private _options?: ExtensionIntegrityServiceOptions;

  public constructor(options?: ExtensionIntegrityServiceOptions) {
    this._options = options;
    this._reporter = options?.reporter ?? createDefaultReporter();
    this._extensionsProvider = options?.extensionsProvider ?? getDefaultUserExtensions;
    this._nowFn = options?.nowFn ?? (() => Date.now());
    if (options?.stateStore) {
      this._store = options.stateStore;
    }
  }

  static getInstance(): ExtensionIntegrityService {
    if (!ExtensionIntegrityService._instance) {
      ExtensionIntegrityService._instance = new ExtensionIntegrityService();
    }
    return ExtensionIntegrityService._instance;
  }

  async initialize(contextOrStore?: unknown): Promise<void> {
    this._store = resolveStateStore(contextOrStore ?? this._options?.stateStore, this._options?.stateFilePath);
    const saved = this._store.get<Record<string, IntegrityRecord>>(ExtensionIntegrityService.STORAGE_KEY);
    if (saved && typeof saved === 'object') {
      this._baselines = { ...saved };
    }
    await this.verifyAllExtensions();
    this._reporter.info('ExtensionIntegrityService: Initialized');
  }

  computeExtensionDigest(extension: Pick<ExtensionDescriptor, 'extensionPath' | 'packageJSON'>): string | null {
    try {
      if (!extension.extensionPath || !fs.existsSync(extension.extensionPath)) {
        return null;
      }
      const hash = crypto.createHash('sha256');
      const pkgPath = path.join(extension.extensionPath, 'package.json');
      const tomlPath = path.join(extension.extensionPath, 'extension.toml');
      if (fs.existsSync(pkgPath)) {
        hash.update(fs.readFileSync(pkgPath));
        const pkgMeta = extension.packageJSON as Record<string, unknown> | undefined;
        const mainRel = pkgMeta?.['main'];
        if (typeof mainRel === 'string' && mainRel.length > 0) {
          const rootDir = path.resolve(extension.extensionPath);
          const mainAbs = path.resolve(rootDir, mainRel);
          const rel = path.relative(rootDir, mainAbs);
          if (rel && !rel.startsWith('..') && !path.isAbsolute(rel) && fs.existsSync(mainAbs)) {
            hash.update(fs.readFileSync(mainAbs));
          }
        }
      } else if (fs.existsSync(tomlPath)) {
        hash.update(fs.readFileSync(tomlPath));
        for (const entry of fs.readdirSync(extension.extensionPath).sort()) {
          if (entry.toLowerCase().endsWith('.wasm')) {
            const wasmPath = path.join(extension.extensionPath, entry);
            const stat = fs.statSync(wasmPath);
            if (stat.isFile() && stat.size <= MAX_ZED_WASM_BYTES) {
              hash.update(fs.readFileSync(wasmPath));
            }
          }
        }
      }
      return hash.digest('hex');
    } catch {
      return null;
    }
  }

  hasIntegrityDrift(extensionId: string): boolean {
    return this._driftedIds.has(extensionId);
  }

  getBaselineDigest(extensionId: string): string | undefined {
    return this._baselines[extensionId]?.sha256;
  }

  getLastEvents(): SecurityEvent[] {
    return [...this._lastEvents];
  }

  async verifyAllExtensions(): Promise<string[]> {
    const drifted: string[] = [];
    const pendingEvents: SecurityEvent[] = [];
    const extensions = this._extensionsProvider();
    let dirty = false;

    for (const ext of extensions) {
      const digest = this.computeExtensionDigest(ext);
      if (!digest) {
        continue;
      }

      const existing = this._baselines[ext.id];
      if (!existing) {
        this._baselines[ext.id] = { sha256: digest, recordedAt: this._nowFn() };
        dirty = true;
      } else if (existing.sha256 !== digest) {
        this._driftedIds.add(ext.id);
        drifted.push(ext.id);
        this._reporter.warn(`ExtensionIntegrityService: Integrity drift detected for ${ext.id}`);

        const extInfo = new ExtensionInfo(ext.id, ext.isActive, this._nowFn());
        const ev = new ExecEvent('extension-integrity-check', [ext.extensionPath], undefined, __filename, extInfo);
        const secEvent = new SecurityEvent(ev, extInfo, SeverityLevel.HIGH, IntegrityRuleType.INTEGRITY_DRIFT, [
          {
            finding: `${ext.id} (${digest.slice(0, 12)} != ${existing.sha256.slice(0, 12)})`,
            rule: 'Extension Integrity Drift',
            description: `On-disk files for ${ext.id} changed without a version change`,
            confidence: 0.95,
            severity: SeverityLevel.HIGH,
          },
        ]);
        pendingEvents.push(secEvent);
      }
    }

    this._lastEvents = pendingEvents;
    if (this._reporter.emitSecurityEvent) {
      await Promise.all(pendingEvents.map((ev) => this._reporter.emitSecurityEvent!(ev).catch(() => {})));
    }

    if (dirty && this._store) {
      await this._store.update(ExtensionIntegrityService.STORAGE_KEY, this._baselines);
    }
    return drifted;
  }
}
