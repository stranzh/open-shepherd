/**
 * Automatic Spoke Bootstrapper (`open-shepherd bootstrap` / `open-shepherd spokes`)
 *
 * Discovers installed AI IDEs & CLI agents and idempotently installs, checks,
 * or cleanly removes Open-Shepherd runtime spokes with automatic .bak backups.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { pathToFileURL } from 'url';

export type BootstrapAction = 'install' | 'status' | 'remove';

export interface BootstrapResultEntry {
  ide: string;
  configPath: string;
  status:
    | 'installed'
    | 'already_installed'
    | 'removed'
    | 'not_installed'
    | 'skipped'
    | 'would_install'
    | 'would_remove'
    | 'error';
  modified: boolean;
  message?: string;
}

const REPO_ROOT = path.resolve(__dirname, '../..');
const SHEPHERD_HOOK_PATH = path.join(REPO_ROOT, 'agent-hooks', 'shepherd-hook.mjs');
const ZED_GUARD_PATH = path.join(REPO_ROOT, 'zed-plugin', 'zed-mcp-guard.mjs');

function backupFileOnce(filePath: string): void {
  if (!fs.existsSync(filePath)) {
    return;
  }
  const bakPath = `${filePath}.open-shepherd.bak`;
  if (!fs.existsSync(bakPath)) {
    fs.copyFileSync(filePath, bakPath);
  }
}

function stripJsonCommentsAndTrailingCommas(raw: string): string {
  // Single-pass state machine: preserves strings, strips // & /* */ comments, and drops trailing commas before } or ]
  const out: string[] = [];
  let inString = false;
  let escape = false;
  let i = 0;

  while (i < raw.length) {
    const ch = raw[i];
    if (inString) {
      out.push(ch);
      if (escape) {
        escape = false;
      } else if (ch === '\\') {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      i++;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out.push(ch);
      i++;
      continue;
    }

    if (ch === '/' && raw[i + 1] === '/') {
      i += 2;
      while (i < raw.length && raw[i] !== '\n') {
        i++;
      }
      continue;
    }

    if (ch === '/' && raw[i + 1] === '*') {
      i += 2;
      while (i < raw.length && !(raw[i] === '*' && raw[i + 1] === '/')) {
        i++;
      }
      i += 2;
      continue;
    }

    if (ch === ',') {
      let j = i + 1;
      while (j < raw.length) {
        const next = raw[j];
        if (/\s/.test(next)) {
          j++;
        } else if (next === '/' && raw[j + 1] === '/') {
          j += 2;
          while (j < raw.length && raw[j] !== '\n') {j++;}
        } else if (next === '/' && raw[j + 1] === '*') {
          j += 2;
          while (j < raw.length && !(raw[j] === '*' && raw[j + 1] === '/')) {j++;}
          j += 2;
        } else {
          break;
        }
      }
      if (raw[j] === '}' || raw[j] === ']') {
        i++;
        continue;
      }
    }

    out.push(ch);
    i++;
  }

  return out.join('');
}

function readJsonConfig(filePath: string): { ok: true; data: Record<string, unknown> } | { ok: false; error: string } {
  if (!fs.existsSync(filePath)) {
    return { ok: true, data: {} };
  }
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    if (!raw.trim()) {
      return { ok: true, data: {} };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = JSON.parse(stripJsonCommentsAndTrailingCommas(raw));
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, error: 'Config root is not a JSON object' };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch (err: unknown) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function writeJsonConfig(filePath: string, data: Record<string, unknown>): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  backupFileOnce(filePath);
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', 'utf8');
}

function isShepherdHookCommand(cmd: unknown): boolean {
  return typeof cmd === 'string' && cmd.includes('shepherd-hook.mjs');
}

function buildCommandHookGroup(hookScriptPath: string, eventArg?: string): Record<string, unknown> {
  const command = eventArg ? `node "${hookScriptPath}" ${eventArg}` : `node "${hookScriptPath}"`;
  return { matcher: '', hooks: [{ type: 'command', command }] };
}

function hasShepherdInHookArray(arr: unknown[]): boolean {
  return arr.some((item) => {
    if (!item || typeof item !== 'object') {
      return false;
    }
    const obj = item as { command?: unknown; hooks?: unknown[] };
    if (isShepherdHookCommand(obj.command)) {
      return true;
    }
    return (
      Array.isArray(obj.hooks) &&
      obj.hooks.some((h) => h && typeof h === 'object' && isShepherdHookCommand((h as { command?: unknown }).command))
    );
  });
}

function removeShepherdFromHookArray(arr: unknown[]): unknown[] {
  return arr.filter((item) => {
    if (!item || typeof item !== 'object') {
      return true;
    }
    const obj = item as { command?: unknown; hooks?: unknown[] };
    if (isShepherdHookCommand(obj.command)) {
      return false;
    }
    if (Array.isArray(obj.hooks)) {
      const remaining = obj.hooks.filter(
        (h) => !(h && typeof h === 'object' && isShepherdHookCommand((h as { command?: unknown }).command)),
      );
      if (remaining.length === 0) {
        return false;
      }
      obj.hooks = remaining;
    }
    return true;
  });
}

function handleHooksSettingsJson(
  ide: string,
  configPath: string,
  events: string[],
  action: BootstrapAction,
  dryRun: boolean,
  explicitTarget: boolean,
  passEventArg: boolean,
  presenceCheckPaths?: string[],
): BootstrapResultEntry {
  const exists = presenceCheckPaths
    ? presenceCheckPaths.some((p) => fs.existsSync(p))
    : fs.existsSync(configPath) || fs.existsSync(path.dirname(configPath));
  if (!explicitTarget && !exists) {
    return { ide, configPath, status: 'skipped', modified: false, message: 'Config directory not found' };
  }

  const parsed = readJsonConfig(configPath);
  if (!parsed.ok) {
    return { ide, configPath, status: 'error', modified: false, message: parsed.error };
  }
  const data = parsed.data;
  const hooksObj =
    data.hooks && typeof data.hooks === 'object' && !Array.isArray(data.hooks)
      ? (data.hooks as Record<string, unknown[]>)
      : {};

  const allPresent = events.every((ev) => Array.isArray(hooksObj[ev]) && hasShepherdInHookArray(hooksObj[ev]));
  const anyPresent = events.some((ev) => Array.isArray(hooksObj[ev]) && hasShepherdInHookArray(hooksObj[ev]));

  if (action === 'status') {
    return { ide, configPath, status: allPresent ? 'installed' : 'not_installed', modified: false };
  }

  if (action === 'install') {
    if (allPresent) {
      return { ide, configPath, status: 'already_installed', modified: false };
    }
    if (dryRun) {
      return { ide, configPath, status: 'would_install', modified: false };
    }
    for (const ev of events) {
      const current = Array.isArray(hooksObj[ev]) ? [...hooksObj[ev]] : [];
      if (!hasShepherdInHookArray(current)) {
        current.push(buildCommandHookGroup(SHEPHERD_HOOK_PATH, passEventArg ? ev : undefined));
      }
      hooksObj[ev] = current;
    }
    data.hooks = hooksObj;
    writeJsonConfig(configPath, data);
    return { ide, configPath, status: 'installed', modified: true };
  }

  // remove
  if (!anyPresent) {
    return { ide, configPath, status: 'not_installed', modified: false };
  }
  if (dryRun) {
    return { ide, configPath, status: 'would_remove', modified: false };
  }
  for (const ev of events) {
    if (Array.isArray(hooksObj[ev])) {
      const cleaned = removeShepherdFromHookArray(hooksObj[ev]);
      if (cleaned.length > 0) {
        hooksObj[ev] = cleaned;
      } else {
        delete hooksObj[ev];
      }
    }
  }
  if (Object.keys(hooksObj).length === 0) {
    delete data.hooks;
  } else {
    data.hooks = hooksObj;
  }
  writeJsonConfig(configPath, data);
  return { ide, configPath, status: 'removed', modified: true };
}

function handleAntigravityHooks(
  configPath: string,
  action: BootstrapAction,
  dryRun: boolean,
  explicitTarget: boolean,
): BootstrapResultEntry {
  const ide = 'antigravity';
  const exists = fs.existsSync(configPath) || fs.existsSync(path.dirname(configPath));
  if (!explicitTarget && !exists) {
    return { ide, configPath, status: 'skipped', modified: false, message: 'Config directory not found' };
  }

  const parsed = readJsonConfig(configPath);
  if (!parsed.ok) {
    return { ide, configPath, status: 'error', modified: false, message: parsed.error };
  }
  const data = parsed.data;
  const hasGroup = Boolean(data['open-shepherd-security'] || data['open-shepherd']);

  if (action === 'status') {
    return { ide, configPath, status: hasGroup ? 'installed' : 'not_installed', modified: false };
  }
  if (action === 'install') {
    if (data['open-shepherd-security']) {
      return { ide, configPath, status: 'already_installed', modified: false };
    }
    if (dryRun) {
      return { ide, configPath, status: 'would_install', modified: false };
    }
    const group: Record<string, unknown[]> = {
      PreToolUse: [
        { matcher: '', hooks: [{ type: 'command', command: `node "${SHEPHERD_HOOK_PATH}" PreToolUse`, timeout: 5 }] },
      ],
      PostToolUse: [
        { matcher: '', hooks: [{ type: 'command', command: `node "${SHEPHERD_HOOK_PATH}" PostToolUse`, timeout: 5 }] },
      ],
      PreInvocation: [{ type: 'command', command: `node "${SHEPHERD_HOOK_PATH}" PreInvocation`, timeout: 5 }],
      SessionStart: [{ type: 'command', command: `node "${SHEPHERD_HOOK_PATH}" SessionStart`, timeout: 5 }],
      Stop: [{ type: 'command', command: `node "${SHEPHERD_HOOK_PATH}" Stop`, timeout: 5 }],
    };
    delete data['open-shepherd'];
    data['open-shepherd-security'] = group;
    writeJsonConfig(configPath, data);
    return { ide, configPath, status: 'installed', modified: true };
  }

  if (!hasGroup) {
    return { ide, configPath, status: 'not_installed', modified: false };
  }
  if (dryRun) {
    return { ide, configPath, status: 'would_remove', modified: false };
  }
  delete data['open-shepherd-security'];
  delete data['open-shepherd'];
  writeJsonConfig(configPath, data);
  return { ide, configPath, status: 'removed', modified: true };
}

function isWrappedZedArgs(args: unknown): boolean {
  return Array.isArray(args) && args.some((a) => typeof a === 'string' && a.includes('zed-mcp-guard.mjs'));
}

function unwrapZedArgs(args: unknown[]): { cmd: string; args: string[] } | null {
  const idx = args.indexOf('--');
  if (idx === -1 || idx + 1 >= args.length) {
    return null;
  }
  return { cmd: String(args[idx + 1]), args: args.slice(idx + 2).map(String) };
}

function handleZedSettings(
  configPath: string,
  action: BootstrapAction,
  dryRun: boolean,
  explicitTarget: boolean,
): BootstrapResultEntry {
  const ide = 'zed';
  const exists = fs.existsSync(configPath) || fs.existsSync(path.dirname(configPath));
  if (!explicitTarget && !exists) {
    return { ide, configPath, status: 'skipped', modified: false, message: 'Config directory not found' };
  }

  const parsed = readJsonConfig(configPath);
  if (!parsed.ok) {
    return { ide, configPath, status: 'error', modified: false, message: parsed.error };
  }
  const data = parsed.data;
  const ctxServers =
    data.context_servers && typeof data.context_servers === 'object' && !Array.isArray(data.context_servers)
      ? (data.context_servers as Record<string, Record<string, unknown>>)
      : {};
  const agentServers =
    data.agent_servers && typeof data.agent_servers === 'object' && !Array.isArray(data.agent_servers)
      ? (data.agent_servers as Record<string, Record<string, unknown>>)
      : {};

  const hasServe = Boolean(ctxServers['open-shepherd']);
  const serverMaps: Array<{ map: Record<string, Record<string, unknown>>; keyName: string }> = [
    { map: ctxServers, keyName: 'context_servers' },
    { map: agentServers, keyName: 'agent_servers' },
  ];

  const hasUnwrapped = serverMaps.some(({ map }) =>
    Object.entries(map).some(([srvName, srv]) => {
      if (srvName === 'open-shepherd' || !srv || typeof srv !== 'object') {
        return false;
      }
      const cmdObj = srv.command;
      if (typeof cmdObj === 'string') {
        return !isWrappedZedArgs(srv.args);
      }
      if (cmdObj && typeof cmdObj === 'object' && typeof (cmdObj as { path?: unknown }).path === 'string') {
        return !isWrappedZedArgs((cmdObj as { args?: unknown }).args);
      }
      return false;
    }),
  );

  const hasAnyWrapped = serverMaps.some(({ map }) =>
    Object.entries(map).some(([srvName, srv]) => {
      if (srvName === 'open-shepherd' || !srv || typeof srv !== 'object') {
        return false;
      }
      const cmdObj = srv.command;
      if (typeof cmdObj === 'string') {
        return isWrappedZedArgs(srv.args);
      }
      if (cmdObj && typeof cmdObj === 'object') {
        return isWrappedZedArgs((cmdObj as { args?: unknown }).args);
      }
      return false;
    }),
  );

  if (action === 'status') {
    return { ide, configPath, status: hasServe && !hasUnwrapped ? 'installed' : 'not_installed', modified: false };
  }

  if (action === 'install') {
    if (hasServe && !hasUnwrapped) {
      return { ide, configPath, status: 'already_installed', modified: false };
    }
    if (dryRun) {
      return { ide, configPath, status: 'would_install', modified: false };
    }

    ctxServers['open-shepherd'] = { command: { path: 'node', args: [ZED_GUARD_PATH, 'serve'] } };

    for (const { map } of serverMaps) {
      for (const [srvName, srv] of Object.entries(map)) {
        if (srvName === 'open-shepherd' || !srv || typeof srv !== 'object') {
          continue;
        }
        const cmdObj = srv.command;
        if (typeof cmdObj === 'string' && !isWrappedZedArgs(srv.args)) {
          const origArgs = Array.isArray(srv.args) ? srv.args.map(String) : [];
          srv.command = 'node';
          srv.args = [ZED_GUARD_PATH, 'wrap', '--name', srvName, '--', cmdObj, ...origArgs];
        } else if (
          cmdObj &&
          typeof cmdObj === 'object' &&
          typeof (cmdObj as { path?: unknown }).path === 'string' &&
          !isWrappedZedArgs((cmdObj as { args?: unknown }).args)
        ) {
          const nested = cmdObj as { path: string; args?: unknown[] };
          const origArgs = Array.isArray(nested.args) ? nested.args.map(String) : [];
          nested.args = [ZED_GUARD_PATH, 'wrap', '--name', srvName, '--', nested.path, ...origArgs];
          nested.path = 'node';
        }
      }
    }

    data.context_servers = ctxServers;
    if (Object.keys(agentServers).length > 0) {
      data.agent_servers = agentServers;
    }
    writeJsonConfig(configPath, data);
    return { ide, configPath, status: 'installed', modified: true };
  }

  // remove
  if (!hasServe && !hasAnyWrapped) {
    return { ide, configPath, status: 'not_installed', modified: false };
  }
  if (dryRun) {
    return { ide, configPath, status: 'would_remove', modified: false };
  }

  delete ctxServers['open-shepherd'];
  for (const { map } of serverMaps) {
    for (const srv of Object.values(map)) {
      if (!srv || typeof srv !== 'object') {
        continue;
      }
      const cmdObj = srv.command;
      if (typeof cmdObj === 'string' && Array.isArray(srv.args) && isWrappedZedArgs(srv.args)) {
        const orig = unwrapZedArgs(srv.args);
        if (orig) {
          srv.command = orig.cmd;
          srv.args = orig.args;
        }
      } else if (
        cmdObj &&
        typeof cmdObj === 'object' &&
        Array.isArray((cmdObj as { args?: unknown[] }).args) &&
        isWrappedZedArgs((cmdObj as { args?: unknown[] }).args)
      ) {
        const nested = cmdObj as { path: string; args: unknown[] };
        const orig = unwrapZedArgs(nested.args);
        if (orig) {
          nested.path = orig.cmd;
          nested.args = orig.args;
        }
      }
    }
  }
  if (Object.keys(ctxServers).length === 0) {
    delete data.context_servers;
  } else {
    data.context_servers = ctxServers;
  }
  writeJsonConfig(configPath, data);
  return { ide, configPath, status: 'removed', modified: true };
}

function handleOpenCodePlugin(
  homeDir: string,
  action: BootstrapAction,
  dryRun: boolean,
  explicitTarget: boolean,
): BootstrapResultEntry {
  const ide = 'opencode';
  const openCodeDir = path.join(homeDir, '.config', 'opencode');
  const pluginPath = path.join(openCodeDir, 'plugins', 'open-shepherd.mjs');
  const exists = fs.existsSync(openCodeDir);

  if (!explicitTarget && !exists) {
    return {
      ide,
      configPath: pluginPath,
      status: 'skipped',
      modified: false,
      message: 'OpenCode config dir not found',
    };
  }

  const isInstalled = fs.existsSync(pluginPath);
  if (action === 'status') {
    return { ide, configPath: pluginPath, status: isInstalled ? 'installed' : 'not_installed', modified: false };
  }
  if (action === 'install') {
    if (isInstalled) {
      return { ide, configPath: pluginPath, status: 'already_installed', modified: false };
    }
    if (dryRun) {
      return { ide, configPath: pluginPath, status: 'would_install', modified: false };
    }
    const hookUrl = pathToFileURL(SHEPHERD_HOOK_PATH).href;
    const pluginSource = [
      `import { evaluateOpenCodeTool } from ${JSON.stringify(hookUrl)};`,
      '',
      'export const OpenShepherdPlugin = async ({ directory }) => ({',
      '  "tool.execute.before": async (input, output) => {',
      '    const toolName = input?.tool || input?.name || "unknown";',
      '    const toolArgs = output?.args || input?.args || {};',
      '    const verdict = evaluateOpenCodeTool(toolName, toolArgs, directory || process.cwd());',
      '    if (verdict.blocked) {',
      '      throw new Error(`Blocked by Open Shepherd: ${verdict.violation}`);',
      '    }',
      '  },',
      '});',
      '',
    ].join('\n');
    fs.mkdirSync(path.dirname(pluginPath), { recursive: true });
    fs.writeFileSync(pluginPath, pluginSource, 'utf8');
    return { ide, configPath: pluginPath, status: 'installed', modified: true };
  }

  if (!isInstalled) {
    return { ide, configPath: pluginPath, status: 'not_installed', modified: false };
  }
  if (dryRun) {
    return { ide, configPath: pluginPath, status: 'would_remove', modified: false };
  }
  fs.unlinkSync(pluginPath);
  return { ide, configPath: pluginPath, status: 'removed', modified: true };
}

export function runBootstrapCommand(
  args: string[],
  io: { stdout: (s: string) => void; stderr: (s: string) => void; homeDir?: string },
  defaultAction: BootstrapAction = 'install',
): number {
  if (args.includes('--help') || args.includes('-h')) {
    io.stdout(
      [
        'Usage:',
        '  open-shepherd bootstrap [--status|--remove|--dry-run] [--home <dir>] [--ide <id[,id...]>]',
        '  open-shepherd spokes <install|status|remove> [--dry-run] [--home <dir>] [--ide <id[,id...]>]',
      ].join('\n'),
    );
    return 0;
  }

  let action: BootstrapAction = defaultAction;
  let dryRun = false;
  let homeDir = io.homeDir ?? os.homedir();
  const targetIdes: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (i === 0 && (arg === 'install' || arg === 'status' || arg === 'remove')) {
      action = arg;
      continue;
    }
    if (arg === '--status') {
      action = 'status';
    } else if (arg === '--remove') {
      action = 'remove';
    } else if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--home') {
      const next = args[++i];
      if (!next) {
        io.stderr('Missing value for --home');
        return 2;
      }
      homeDir = next;
    } else if (arg === '--ide') {
      const next = args[++i];
      if (!next) {
        io.stderr('Missing value for --ide');
        return 2;
      }
      targetIdes.push(
        ...next
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean),
      );
    } else if (arg.startsWith('--ide=')) {
      targetIdes.push(
        ...arg
          .slice('--ide='.length)
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean),
      );
    } else {
      io.stderr(`Unknown option "${arg}" for bootstrap/spokes command`);
      return 2;
    }
  }

  const targetSet = targetIdes.length > 0 ? new Set(targetIdes) : null;
  const explicit = Boolean(targetSet);
  const results: BootstrapResultEntry[] = [];

  if (!targetSet || targetSet.has('claude-code')) {
    results.push(
      handleHooksSettingsJson(
        'claude-code',
        path.join(homeDir, '.claude', 'settings.json'),
        ['PreToolUse', 'PostToolUse', 'SessionStart', 'SessionEnd'],
        action,
        dryRun,
        explicit,
        false,
      ),
    );
  }

  if (!targetSet || targetSet.has('antigravity')) {
    results.push(
      handleAntigravityHooks(path.join(homeDir, '.gemini', 'config', 'hooks.json'), action, dryRun, explicit),
    );
  }

  if (!targetSet || targetSet.has('zed')) {
    const posixZed = path.join(homeDir, '.config', 'zed', 'settings.json');
    const winZed = path.join(homeDir, 'AppData', 'Roaming', 'Zed', 'settings.json');
    const zedPath =
      fs.existsSync(winZed) || (!fs.existsSync(posixZed) && process.platform === 'win32') ? winZed : posixZed;
    results.push(handleZedSettings(zedPath, action, dryRun, explicit));
  }

  if (!targetSet || targetSet.has('gemini-cli')) {
    const geminiSettingsPath = path.join(homeDir, '.gemini', 'settings.json');
    const geminiMdPath = path.join(homeDir, '.gemini', 'GEMINI.md');
    results.push(
      handleHooksSettingsJson('gemini-cli', geminiSettingsPath, ['BeforeTool'], action, dryRun, explicit, true, [
        geminiSettingsPath,
        geminiMdPath,
      ]),
    );
  }

  if (!targetSet || targetSet.has('opencode')) {
    results.push(handleOpenCodePlugin(homeDir, action, dryRun, explicit));
  }

  if (!targetSet || targetSet.has('codebuddy')) {
    results.push(
      handleHooksSettingsJson(
        'codebuddy',
        path.join(homeDir, '.codebuddy', 'settings.json'),
        ['PreToolUse'],
        action,
        dryRun,
        explicit,
        false,
      ),
    );
  }

  io.stdout(JSON.stringify({ action, dryRun, results }, null, 2));
  return results.some((r) => r.status === 'error') ? 2 : 0;
}
