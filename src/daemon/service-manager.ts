/**
 * Two-Tier Service Lifecycle Manager (--system default + --user fallback)
 * and Multi-User Profile Discovery.
 */

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { resolveDefaultConfigPath, ServiceTier } from './host-config';

export type ServiceAction = 'install' | 'uninstall' | 'status';

export interface ServiceCommandStep {
  command: string;
  args: string[];
  description: string;
}

export interface ServicePlan {
  action: ServiceAction;
  tier: ServiceTier;
  platform: NodeJS.Platform;
  serviceName: string;
  unitFilePath?: string;
  unitFileContent?: string;
  steps: ServiceCommandStep[];
  notes: string[];
}

const SKIP_PROFILE_NAMES = new Set(['public', 'default', 'default user', 'all users', 'shared', 'lost+found']);

export function enumerateUserHomes(
  tier: ServiceTier,
  platform: NodeJS.Platform = process.platform,
  usersRoot?: string,
  currentHome: string = os.homedir(),
): string[] {
  if (tier === 'user') {
    return [currentHome];
  }

  const root = usersRoot ?? (platform === 'win32' ? 'C:\\Users' : platform === 'darwin' ? '/Users' : '/home');
  const homes: string[] = [];
  try {
    if (fs.existsSync(root)) {
      for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
        if (!entry.isDirectory()) {
          continue;
        }
        if (entry.name.startsWith('.') || SKIP_PROFILE_NAMES.has(entry.name.toLowerCase())) {
          continue;
        }
        homes.push(platform === 'win32' ? path.win32.join(root, entry.name) : path.join(root, entry.name));
      }
    }
  } catch {
    // Fallback to currentHome below
  }

  return homes.length > 0 ? homes : [currentHome];
}

export function buildServicePlan(
  action: ServiceAction,
  tier: ServiceTier = 'system',
  options?: {
    platform?: NodeJS.Platform;
    nodeExecPath?: string;
    cliEntryPath?: string;
    configPath?: string;
    homeDir?: string;
  },
): ServicePlan {
  const platform = options?.platform ?? process.platform;
  const nodeExec = options?.nodeExecPath ?? process.execPath;
  const cliEntry = options?.cliEntryPath ?? path.resolve(__dirname, '../cli/index.js');
  const configPath = options?.configPath ?? resolveDefaultConfigPath(tier, platform, options?.homeDir);
  const steps: ServiceCommandStep[] = [];
  const notes: string[] = [];

  if (platform === 'win32') {
    if (tier === 'system') {
      const serviceName = 'OpenShepherd';
      const installRoot = path.win32.dirname(cliEntry);
      const dataRoot = 'C:\\ProgramData\\OpenShepherd';
      const binRoot = `${dataRoot}\\bin`;
      const logRoot = `${dataRoot}\\logs`;
      const svcHostExe = `${binRoot}\\OpenShepherdSvcHost.exe`;
      const esc = (v: string) => v.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      const psCompileSvcHost = [
        `New-Item -ItemType Directory -Force -Path '${binRoot}','${logRoot}' | Out-Null;`,
        `$code = @"`,
        `using System; using System.Diagnostics; using System.ServiceProcess;`,
        `public class OpenShepherdHost : ServiceBase {`,
        `  private Process _child;`,
        `  protected override void OnStart(string[] args) {`,
        `    var psi = new ProcessStartInfo("${esc(nodeExec)}", "\\"${esc(cliEntry)}\\" daemon --system --config \\"${esc(configPath)}\\"") { UseShellExecute = false, CreateNoWindow = true };`,
        `    _child = Process.Start(psi);`,
        `    _child.EnableRaisingEvents = true;`,
        `    _child.Exited += (s, e) => { if (_child.ExitCode != 0) Environment.Exit(_child.ExitCode); else Stop(); };`,
        `  }`,
        `  protected override void OnStop() { try { if (_child != null && !_child.HasExited) _child.Kill(); } catch {} }`,
        `  public static void Main() { ServiceBase.Run(new OpenShepherdHost()); }`,
        `}`,
        `"@;`,
        `Add-Type -TypeDefinition $code -ReferencedAssemblies System.ServiceProcess -OutputType ConsoleApplication -OutputAssembly '${svcHostExe}'`,
      ].join(' ');

      if (action === 'install') {
        steps.push(
          {
            command: 'powershell.exe',
            args: ['-NoProfile', '-NonInteractive', '-Command', psCompileSvcHost],
            description: 'Build Windows SCM host wrapper executable & create ProgramData directories',
          },
          {
            command: 'sc.exe',
            args: [
              'create',
              serviceName,
              'binPath=',
              `"${svcHostExe}"`,
              'start=',
              'auto',
              'obj=',
              'LocalSystem',
              'DisplayName=',
              'Open-Shepherd Security Agent',
            ],
            description: 'Register elevated Windows Service (NT AUTHORITY\\SYSTEM)',
          },
          {
            command: 'sc.exe',
            args: ['failure', serviceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/10000/restart/30000'],
            description: 'Configure automatic service recovery on crash/kill',
          },
          {
            command: 'icacls.exe',
            args: [
              installRoot,
              '/inheritance:r',
              '/grant:r',
              'SYSTEM:(OI)(CI)F',
              'Administrators:(OI)(CI)F',
              'Users:(OI)(CI)RX',
            ],
            description: 'Lock CLI binaries/hooks to read-execute for standard users',
          },
          {
            command: 'icacls.exe',
            args: [binRoot, '/inheritance:r', '/grant:r', 'SYSTEM:(OI)(CI)F', 'Administrators:(OI)(CI)F'],
            description: 'Restrict service host binary directory to SYSTEM and Administrators',
          },
          {
            command: 'icacls.exe',
            args: [logRoot, '/inheritance:r', '/grant:r', 'SYSTEM:(OI)(CI)F', 'Administrators:(OI)(CI)F'],
            description: 'Restrict append-only event log directory to SYSTEM and Administrators',
          },
          { command: 'sc.exe', args: ['start', serviceName], description: 'Start OpenShepherd Windows Service' },
        );
        notes.push('Tier 1 (--system): Tamper-proof Windows Service running as NT AUTHORITY\\SYSTEM via SCM wrapper.');
      } else if (action === 'uninstall') {
        steps.push(
          { command: 'sc.exe', args: ['stop', serviceName], description: 'Stop OpenShepherd Windows Service' },
          { command: 'sc.exe', args: ['delete', serviceName], description: 'Delete OpenShepherd Windows Service' },
        );
      } else {
        steps.push({
          command: 'sc.exe',
          args: ['query', serviceName],
          description: 'Query OpenShepherd Windows Service',
        });
      }
      return { action, tier, platform, serviceName, steps, notes };
    }

    const taskName = 'OpenShepherdUserAgent';
    const taskCmd = `"${nodeExec}" "${cliEntry}" daemon --user --config "${configPath}"`;
    if (action === 'install') {
      steps.push(
        {
          command: 'schtasks.exe',
          args: ['/Create', '/SC', 'ONLOGON', '/TN', taskName, '/TR', taskCmd, '/F'],
          description: 'Register unprivileged user Scheduled Task (ONLOGON fallback)',
        },
        { command: 'schtasks.exe', args: ['/Run', '/TN', taskName], description: 'Start OpenShepherd user task' },
      );
      notes.push('Tier 2 (--user): Tamper-evident unprivileged fallback; enable webhook/syslog heartbeat.');
    } else if (action === 'uninstall') {
      steps.push({
        command: 'schtasks.exe',
        args: ['/Delete', '/TN', taskName, '/F'],
        description: 'Remove user Scheduled Task',
      });
    } else {
      steps.push({
        command: 'schtasks.exe',
        args: ['/Query', '/TN', taskName],
        description: 'Query user Scheduled Task',
      });
    }
    return { action, tier, platform, serviceName: taskName, steps, notes };
  }

  if (platform === 'darwin') {
    const label = tier === 'system' ? 'io.openshepherd.daemon' : 'io.openshepherd.user-agent';
    const plistPath =
      tier === 'system'
        ? `/Library/LaunchDaemons/${label}.plist`
        : path.join(options?.homeDir ?? os.homedir(), 'Library', 'LaunchAgents', `${label}.plist`);
    const plistContent = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0"><dict>',
      `  <key>Label</key><string>${label}</string>`,
      '  <key>ProgramArguments</key><array>',
      `    <string>${nodeExec}</string><string>${cliEntry}</string><string>daemon</string><string>--${tier}</string><string>--config</string><string>${configPath}</string>`,
      '  </array>',
      '  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>',
      '</dict></plist>',
    ].join('\n');

    if (action === 'install') {
      steps.push({ command: 'launchctl', args: ['load', '-w', plistPath], description: `Load ${label}` });
    } else if (action === 'uninstall') {
      steps.push({ command: 'launchctl', args: ['unload', '-w', plistPath], description: `Unload ${label}` });
    } else {
      steps.push({ command: 'launchctl', args: ['list', label], description: `Inspect ${label}` });
    }
    return {
      action,
      tier,
      platform,
      serviceName: label,
      unitFilePath: plistPath,
      unitFileContent: plistContent,
      steps,
      notes,
    };
  }

  // Linux systemd
  const serviceName = 'open-shepherd.service';
  const unitPath =
    tier === 'system'
      ? `/etc/systemd/system/${serviceName}`
      : path.join(options?.homeDir ?? os.homedir(), '.config', 'systemd', 'user', serviceName);
  const unitContent = [
    '[Unit]',
    'Description=Open-Shepherd Security Agent',
    'After=network.target',
    '',
    '[Service]',
    `ExecStart="${nodeExec}" "${cliEntry}" daemon --${tier} --config "${configPath}"`,
    'Restart=always',
    'RestartSec=5',
    '',
    '[Install]',
    tier === 'system' ? 'WantedBy=multi-user.target' : 'WantedBy=default.target',
  ].join('\n');

  const ctlArgsPrefix = tier === 'system' ? [] : ['--user'];
  if (action === 'install') {
    steps.push(
      { command: 'systemctl', args: [...ctlArgsPrefix, 'daemon-reload'], description: 'Reload systemd units' },
      {
        command: 'systemctl',
        args: [...ctlArgsPrefix, 'enable', '--now', serviceName],
        description: `Enable & start ${serviceName}`,
      },
    );
  } else if (action === 'uninstall') {
    steps.push({
      command: 'systemctl',
      args: [...ctlArgsPrefix, 'disable', '--now', serviceName],
      description: `Disable ${serviceName}`,
    });
  } else {
    steps.push({
      command: 'systemctl',
      args: [...ctlArgsPrefix, 'status', serviceName],
      description: `Status of ${serviceName}`,
    });
  }
  return { action, tier, platform, serviceName, unitFilePath: unitPath, unitFileContent: unitContent, steps, notes };
}

export function runServiceCommand(
  args: string[],
  io: { stdout: (s: string) => void; stderr: (s: string) => void; homeDir?: string },
): number {
  if (args.includes('--help') || args.includes('-h')) {
    io.stdout(
      'Usage: open-shepherd service <install|uninstall|status> [--system|--user] [--dry-run] [--config <path>]',
    );
    return 0;
  }

  const action = args[0] as ServiceAction | undefined;
  if (!action || !['install', 'uninstall', 'status'].includes(action)) {
    io.stderr(
      'Usage: open-shepherd service <install|uninstall|status> [--system|--user] [--dry-run] [--config <path>]',
    );
    return 2;
  }

  let tier: ServiceTier = 'system';
  let dryRun = false;
  let configPath: string | undefined;

  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--system') {
      tier = 'system';
    } else if (arg === '--user') {
      tier = 'user';
    } else if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--config') {
      const next = args[++i];
      if (!next) {
        io.stderr('Missing value for --config');
        return 2;
      }
      configPath = next;
    } else {
      io.stderr(`Unknown option "${arg}" for service command`);
      return 2;
    }
  }

  const plan = buildServicePlan(action, tier, { configPath, homeDir: io.homeDir });
  if (dryRun) {
    io.stdout(JSON.stringify(plan, null, 2));
    return 0;
  }

  if (action === 'install' && plan.unitFilePath && plan.unitFileContent) {
    fs.mkdirSync(path.dirname(plan.unitFilePath), { recursive: true });
    fs.writeFileSync(plan.unitFilePath, plan.unitFileContent, 'utf8');
  }

  for (const step of plan.steps) {
    const res = spawnSync(step.command, step.args, { encoding: 'utf8' });
    if (res.stdout) {
      io.stdout(res.stdout.trimEnd());
    }
    if (res.status !== 0) {
      if (action === 'uninstall' && step.command === 'sc.exe' && step.args[0] === 'stop') {
        continue;
      }
      if (res.stderr) {
        io.stderr(res.stderr.trimEnd());
      }
      return res.status ?? 2;
    }
  }

  if (action === 'uninstall' && plan.unitFilePath && fs.existsSync(plan.unitFilePath)) {
    try {
      fs.unlinkSync(plan.unitFilePath);
    } catch {
      // ignore
    }
  }

  return 0;
}
