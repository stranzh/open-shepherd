/**
 * Headless Extension Supply-Chain Audit
 *
 * Runs MetadataAnalyzer + SourceAnalyzer (including GlassWorm & tail bundle scan),
 * ExtensionIntegrityService, AgeHoldService, and RevocationService on disk
 * with zero VS Code installation required.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { WorkspaceFinding, WorkspaceRuleType } from '../detection/workspace-rule-types';
import { SeverityLevel } from '../lib/events/sec-events';
import { RiskLevel } from '../lib/heuristics';
import { ExtensionDescriptor, ExtensionPackageJSON, FileStateStore } from '../lib/runtime-host';
import { AgeHoldService } from '../lib/services/age-hold-service';
import { ExtensionIntegrityService } from '../lib/services/extension-integrity-service';
import { RevocationService } from '../lib/services/revocation-service';
import { MetadataAnalyzer } from '../scanner/metadata-analyzer';
import { collectIdeInventory, InstalledExtensionEntry } from './inventory';

export interface AuditInstalledExtensionsOptions {
  homeDir?: string;
  targetIdes?: string[];
  stateFilePath?: string;
  fetchFn?: typeof fetch;
  nowFn?: () => number;
  offline?: boolean;
}

function readPackageJsonSafe(extPath: string): ExtensionPackageJSON | undefined {
  const pkgPath = path.join(extPath, 'package.json');
  try {
    if (!fs.existsSync(pkgPath)) {
      return undefined;
    }
    return JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as ExtensionPackageJSON;
  } catch {
    return undefined;
  }
}

function toExtensionDescriptor(entry: InstalledExtensionEntry): ExtensionDescriptor {
  const packageJSON = readPackageJsonSafe(entry.path) ?? {
    name: entry.name,
    publisher: entry.publisher,
    version: entry.version,
  };
  const version = entry.version || packageJSON.version || '0.0.0';
  return {
    id: `${entry.ide}:${entry.id}-${version}`,
    displayName: entry.id,
    isActive: false,
    isBuiltIn: false,
    extensionPath: entry.path,
    packageJSON,
    ide: entry.ide,
  };
}

function mapPatternSeverity(severity: string): SeverityLevel {
  const upper = severity.toUpperCase();
  if (upper === 'HIGH' || upper === 'CRITICAL') {
    return SeverityLevel.HIGH;
  }
  if (upper === 'MEDIUM' || upper === 'WARN') {
    return SeverityLevel.MEDIUM;
  }
  return SeverityLevel.LOW;
}

export async function auditInstalledExtensions(options?: AuditInstalledExtensionsOptions): Promise<WorkspaceFinding[]> {
  const homeDir = options?.homeDir ?? os.homedir();
  const inventory = collectIdeInventory(homeDir, { targetIdes: options?.targetIdes });
  if (inventory.extensions.length === 0) {
    return [];
  }

  const descriptors = inventory.extensions.map(toExtensionDescriptor);
  const findings: WorkspaceFinding[] = [];
  const statePath = options?.stateFilePath ?? path.join(homeDir, '.open-shepherd', 'state.json');
  const stateStore = new FileStateStore(statePath);
  const collectedEvents: Array<{ source: string; event: import('../lib/events/sec-events').SecurityEvent }> = [];
  const makeCollectingReporter = (source: string) => ({
    info: () => {},
    warn: () => {},
    error: () => {},
    debug: () => {},
    emitSecurityEvent: async (event: import('../lib/events/sec-events').SecurityEvent) => {
      collectedEvents.push({ source, event });
    },
  });

  // 1. Metadata + SourceAnalyzer (including GlassWorm invisible-Unicode & 25 MB tail scan)
  for (const ext of descriptors) {
    const result = await MetadataAnalyzer.analyzeExtensionCombined(ext);
    for (const pattern of result.suspiciousPatterns) {
      findings.push({
        ruleId: `extension_${pattern.category.toLowerCase()}_${pattern.pattern.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`,
        ruleName: pattern.pattern,
        type: WorkspaceRuleType.VSCODE_CONFIG,
        severity: mapPatternSeverity(pattern.severity),
        filePath: ext.extensionPath,
        finding: `${ext.displayName} (${ext.ide || 'ide'}): ${pattern.pattern}`,
        description: pattern.description,
        confidence: result.overallRisk === RiskLevel.High ? 0.95 : 0.85,
      });
    }
  }

  // 2. Extension Integrity Drift baseline & verification
  const integritySvc = new ExtensionIntegrityService({
    stateStore,
    reporter: makeCollectingReporter('integrity'),
    extensionsProvider: () => descriptors,
    nowFn: options?.nowFn,
  });
  await integritySvc.initialize(stateStore);
  for (const secEv of integritySvc.getLastEvents()) {
    const ioc = secEv.iocs[0];
    findings.push({
      ruleId: 'extension_integrity_drift',
      ruleName: ioc?.rule || 'Extension Integrity Drift',
      type: WorkspaceRuleType.VSCODE_CONFIG,
      severity: secEv.severity,
      filePath: secEv.extension?.id
        ? descriptors.find((d) => d.id === secEv.extension?.id)?.extensionPath || homeDir
        : homeDir,
      finding: ioc?.finding || secEv.extension?.id || 'integrity_drift',
      description: ioc?.description || 'On-disk extension files drifted without version change',
      confidence: ioc?.confidence ?? 0.95,
    });
  }

  // 3. Online / cached supply-chain checks (VS Marketplace & Open VSX)
  const marketplaceDescriptors = descriptors.filter((d) => d.ide !== 'zed');
  if (
    !options?.offline &&
    marketplaceDescriptors.length > 0 &&
    (options?.fetchFn || typeof globalThis.fetch === 'function')
  ) {
    const revocationSvc = new RevocationService({
      fetchFn: options?.fetchFn,
      nowFn: options?.nowFn,
      stateStore,
      reporter: makeCollectingReporter('revocation'),
      extensionsProvider: () => marketplaceDescriptors,
    });
    await revocationSvc.initialize(stateStore);

    const ageHoldSvc = new AgeHoldService({
      fetchFn: options?.fetchFn,
      nowFn: options?.nowFn,
      stateStore,
      reporter: makeCollectingReporter('age-hold'),
      extensionsProvider: () => marketplaceDescriptors,
      emitTransportEvent: false,
    });
    await ageHoldSvc.initialize(stateStore);

    for (const item of collectedEvents) {
      const secEv = item.event;
      const ioc = secEv.iocs[0];
      const extPath = descriptors.find((d) => d.id === secEv.extension?.id)?.extensionPath || homeDir;
      if (item.source === 'revocation') {
        findings.push({
          ruleId: 'extension_revoked_marketplace',
          ruleName: ioc?.rule || 'Revoked Marketplace Extension Installed',
          type: WorkspaceRuleType.VSCODE_CONFIG,
          severity: secEv.severity,
          filePath: extPath,
          finding: ioc?.finding || secEv.extension?.id || 'revoked_extension',
          description: ioc?.description || 'Installed extension appears on marketplace revocation feed',
          confidence: ioc?.confidence ?? 0.99,
        });
      } else {
        findings.push({
          ruleId: 'extension_age_hold_violation',
          ruleName: ioc?.rule || 'Extension Age-Hold Violation',
          type: WorkspaceRuleType.VSCODE_CONFIG,
          severity: secEv.severity,
          filePath: extPath,
          finding: ioc?.finding || secEv.extension?.id || 'age_hold_violation',
          description: ioc?.description || 'Extension was published or updated within the 48-hour age-hold window',
          confidence: ioc?.confidence ?? 0.9,
        });
      }
    }
  }

  return findings;
}
