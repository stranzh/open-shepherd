import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { resolveInstalledZedVersion } from '../detection/editor-config-rules';
import { IDE_AND_AGENT_REGISTRY } from '../detection/ide-registry';

export interface InstalledIdeEntry {
  id: string;
  name: string;
  version?: string;
  matchedHomePaths: string[];
}

export interface InstalledExtensionEntry {
  ide: string;
  id: string;
  name: string;
  publisher?: string;
  version?: string;
  path: string;
}

export interface IdeInventoryReport {
  timestamp: string;
  hostname: string;
  homeDir: string;
  ides: InstalledIdeEntry[];
  extensions: InstalledExtensionEntry[];
}

const EXTENSION_DIRS: Array<{ ide: string; relPath: string }> = [
  { ide: 'vscode', relPath: path.join('.vscode', 'extensions') },
  { ide: 'cursor', relPath: path.join('.cursor', 'extensions') },
  { ide: 'vscodium', relPath: path.join('.vscode-oss', 'extensions') },
  { ide: 'windsurf', relPath: path.join('.windsurf', 'extensions') },
  { ide: 'kiro', relPath: path.join('.kiro', 'extensions') },
];

const ZED_EXTENSION_REL_DIRS: string[] = [
  path.join('.local', 'share', 'zed', 'extensions', 'installed'),
  path.join('Library', 'Application Support', 'Zed', 'extensions', 'installed'),
  path.join('AppData', 'Local', 'Zed', 'extensions', 'installed'),
];

export interface ParsedZedExtensionManifest {
  id?: string;
  name?: string;
  version?: string;
  publisher?: string;
  hasContextServers: boolean;
}

export function parseZedExtensionToml(content: string): ParsedZedExtensionManifest {
  let id: string | undefined;
  let name: string | undefined;
  let version: string | undefined;
  let publisher: string | undefined;
  let hasContextServers = false;
  let currentSection = '';
  let inMultilineAuthors = false;

  const extractAuthor = (raw: string): void => {
    const firstAuthor = /["']([^"']+)["']/.exec(raw);
    if (firstAuthor && firstAuthor[1]) {
      const cleanAuthor = firstAuthor[1]
        .replace(/<[^>]*>/g, '')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9-]+/g, '-')
        .replace(/^-+|-+$/g, '');
      if (cleanAuthor) {
        publisher = cleanAuthor;
      }
    }
  };

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }

    if (inMultilineAuthors) {
      if (!publisher) {
        extractAuthor(line);
      }
      if (line.includes(']')) {
        inMultilineAuthors = false;
      }
      continue;
    }

    const sectionMatch = /^\[([^\]]+)\](?:\s*#.*)?$/.exec(line);
    if (sectionMatch) {
      currentSection = sectionMatch[1].trim().toLowerCase();
      if (
        currentSection === 'context_servers' ||
        currentSection.startsWith('context_servers.') ||
        currentSection === 'agent_servers' ||
        currentSection.startsWith('agent_servers.')
      ) {
        hasContextServers = true;
      }
      continue;
    }
    if (currentSection && currentSection !== 'extension') {
      continue;
    }
    const kvMatch = /^([a-z0-9_]+)\s*=\s*(.+)$/i.exec(line);
    if (!kvMatch) {
      continue;
    }
    const key = kvMatch[1].toLowerCase();
    const rawVal = kvMatch[2].trim();
    const strMatch = /^["']([^"']*)["']/.exec(rawVal);

    if (key === 'id' && strMatch && strMatch[1]) {
      id = strMatch[1].trim();
    } else if (key === 'name' && strMatch && strMatch[1]) {
      name = strMatch[1].trim();
    } else if (key === 'version' && strMatch && strMatch[1]) {
      version = strMatch[1].trim();
    } else if (key === 'authors') {
      extractAuthor(rawVal);
      if (rawVal.startsWith('[') && !rawVal.includes(']')) {
        inMultilineAuthors = true;
      }
    }
  }

  return { id, name, version, publisher, hasContextServers };
}

function expandHomePath(homeDir: string, p: string): string {
  if (p.startsWith('~/') || p.startsWith('~\\')) {
    return path.join(homeDir, p.slice(2));
  }
  return p;
}

/**
 * Collects host inventory of installed AI IDEs/agents and their extensions.
 */
export function collectIdeInventory(
  homeDir: string = os.homedir(),
  options?: { targetIdes?: string[] },
): IdeInventoryReport {
  const targetSet =
    options?.targetIdes && options.targetIdes.length > 0
      ? new Set(options.targetIdes.map((id) => id.trim().toLowerCase()).filter(Boolean))
      : null;
  const ides: InstalledIdeEntry[] = [];

  for (const entry of IDE_AND_AGENT_REGISTRY) {
    if (targetSet && !targetSet.has(entry.id.toLowerCase())) {
      continue;
    }
    const matchedHomePaths: string[] = [];
    for (const hp of entry.homePaths) {
      const resolved = expandHomePath(homeDir, hp);
      if (fs.existsSync(resolved)) {
        matchedHomePaths.push(resolved);
      }
    }
    if (matchedHomePaths.length > 0) {
      let version: string | undefined;
      if (entry.id === 'zed') {
        version = resolveInstalledZedVersion(homeDir)?.version;
      }
      ides.push({ id: entry.id, name: entry.name, version, matchedHomePaths });
    }
  }

  const extensions: InstalledExtensionEntry[] = [];
  for (const extDirSpec of EXTENSION_DIRS) {
    if (targetSet && !targetSet.has(extDirSpec.ide.toLowerCase())) {
      continue;
    }
    const extRoot = path.join(homeDir, extDirSpec.relPath);
    if (!fs.existsSync(extRoot)) {
      continue;
    }

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(extRoot, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const dirent of entries) {
      if (!dirent.isDirectory() && !dirent.isSymbolicLink()) {
        continue;
      }
      const extPath = path.join(extRoot, dirent.name);
      const pkgPath = path.join(extPath, 'package.json');
      if (!fs.existsSync(pkgPath)) {
        continue;
      }
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
          name?: unknown;
          publisher?: unknown;
          version?: unknown;
        };
        const name = typeof pkg.name === 'string' ? pkg.name : dirent.name;
        const publisher = typeof pkg.publisher === 'string' ? pkg.publisher : undefined;
        const version = typeof pkg.version === 'string' ? pkg.version : undefined;
        const id = publisher ? `${publisher}.${name}` : name;

        extensions.push({ ide: extDirSpec.ide, id, name, publisher, version, path: extPath });
      } catch {
        // Skip malformed extension package.json
      }
    }
  }

  if (!targetSet || targetSet.has('zed')) {
    for (const relZedExtDir of ZED_EXTENSION_REL_DIRS) {
      const extRoot = path.join(homeDir, relZedExtDir);
      if (!fs.existsSync(extRoot)) {
        continue;
      }

      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(extRoot, { withFileTypes: true });
      } catch {
        continue;
      }

      for (const dirent of entries) {
        if (!dirent.isDirectory() && !dirent.isSymbolicLink()) {
          continue;
        }
        const extPath = path.join(extRoot, dirent.name);
        const tomlPath = path.join(extPath, 'extension.toml');
        if (!fs.existsSync(tomlPath)) {
          continue;
        }
        try {
          const parsed = parseZedExtensionToml(fs.readFileSync(tomlPath, 'utf8'));
          const id = parsed.id || dirent.name;
          const name = parsed.name || id;
          extensions.push({
            ide: 'zed',
            id,
            name,
            publisher: parsed.publisher,
            version: parsed.version,
            path: extPath,
          });
        } catch {
          // Skip unreadable extension.toml
        }
      }
    }
  }

  return { timestamp: new Date().toISOString(), hostname: os.hostname(), homeDir, ides, extensions };
}

/**
 * Formats an IdeInventoryReport as OCSF Inventory Info (class_uid: 5001) JSONL.
 */
export function formatInventoryOcsf(inventory: IdeInventoryReport): string {
  const lines: string[] = [];

  for (const ide of inventory.ides) {
    lines.push(
      JSON.stringify({
        class_uid: 5001,
        category_uid: 5,
        activity_id: 2,
        time: inventory.timestamp,
        device: { hostname: inventory.hostname },
        software: {
          name: ide.name,
          uid: ide.id,
          version: ide.version,
          type: 'ide',
          install_paths: ide.matchedHomePaths,
        },
      }),
    );
  }

  for (const ext of inventory.extensions) {
    lines.push(
      JSON.stringify({
        class_uid: 5001,
        category_uid: 5,
        activity_id: 2,
        time: inventory.timestamp,
        device: { hostname: inventory.hostname },
        software: {
          name: ext.name,
          uid: ext.id,
          vendor_name: ext.publisher,
          version: ext.version,
          type: 'ide_extension',
          parent_uid: ext.ide,
          install_path: ext.path,
        },
      }),
    );
  }

  return lines.join('\n');
}
