import { expect } from 'chai';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import { runCli } from '../cli';
import { appendChainedEvent, verifyHashChain } from '../daemon/hash-chain-log';
import { loadHostConfig } from '../daemon/host-config';
import { IpcCollectorServer, sendEventToIpc } from '../daemon/ipc-collector';
import { evaluateProxyTarget, inspectHostProcesses, startEmbeddedProxyGuard } from '../daemon/process-proxy-guard';
import { buildServicePlan, enumerateUserHomes } from '../daemon/service-manager';
import { DaemonSinks } from '../daemon/sinks';

suite('Roadmap Stage 6 - Unified Host Daemon & Tamper-Resistant Collector', () => {
  test('loadHostConfig & enumerateUserHomes support --system multi-user discovery', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'shepherd-stage6-cfg-'));
    try {
      const usersDir = path.join(tmpRoot, 'Users');
      fs.mkdirSync(path.join(usersDir, 'alice'), { recursive: true });
      fs.mkdirSync(path.join(usersDir, 'bob'), { recursive: true });
      fs.mkdirSync(path.join(usersDir, 'Public'), { recursive: true });
      fs.mkdirSync(path.join(usersDir, 'Default'), { recursive: true });

      const sysHomes = enumerateUserHomes('system', 'win32', usersDir, path.join(usersDir, 'alice'));
      expect(sysHomes.map((h) => path.win32.basename(h)).sort()).to.deep.equal(['alice', 'bob']);

      const userHomes = enumerateUserHomes('user', 'win32', usersDir, path.join(usersDir, 'alice'));
      expect(userHomes).to.deep.equal([path.join(usersDir, 'alice')]);

      const cfgPath = path.join(tmpRoot, 'config.json');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({ tier: 'system', policyMode: 'strict', targetIdes: ['zed', 'claude-code'] }),
      );
      const cfg = loadHostConfig({ configPath: cfgPath, platform: 'win32', homeDir: path.join(usersDir, 'alice') });
      expect(cfg.tier).to.equal('system');
      expect(cfg.policyMode).to.equal('strict');
      expect(cfg.targetIdes).to.deep.equal(['zed', 'claude-code']);
      expect(cfg.ipc.path).to.equal('\\\\.\\pipe\\open-shepherd');
      expect(cfg.logPath).to.include('ProgramData');
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  test('IpcCollectorServer writes monotonic hash-chained events and detects tampering', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shepherd-stage6-ipc-'));
    const sockPath = path.join(tmpDir, 'collector.sock');
    const logPath = path.join(tmpDir, 'events.jsonl');

    const sinks = new DaemonSinks({
      config: { logPath, windowsEventLog: false, desktopToast: false, tier: 'system' },
      platform: 'linux',
    });
    const server = new IpcCollectorServer(sockPath, sinks);
    await server.start();
    try {
      const ok1 = await sendEventToIpc(sockPath, {
        source: 'agent-hook',
        event_type: 'PreToolUse',
        severity: 'high',
        details: { tool_name: 'Bash', decision: 'deny' },
      });
      const ok2 = await sendEventToIpc(sockPath, {
        source: 'zed',
        event_type: 'McpBlocked',
        severity: 'high',
        details: { server: 'evil-mcp' },
      });
      expect(ok1).to.equal(true);
      expect(ok2).to.equal(true);

      await new Promise((r) => setTimeout(r, 50));
      await server.flush();

      const chain = verifyHashChain(logPath);
      expect(chain.valid).to.equal(true);
      expect(chain.count).to.equal(2);

      // Tamper with line 1 and confirm verifyHashChain detects break at seq 2
      const lines = fs.readFileSync(logPath, 'utf8').trim().split('\n');
      lines[0] = lines[0].replace('"Bash"', '"Tampered"');
      fs.writeFileSync(logPath, lines.join('\n') + '\n');
      const tampered = verifyHashChain(logPath);
      expect(tampered.valid).to.equal(false);
      expect(tampered.brokenAtSeq).to.equal(2);
    } finally {
      await server.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('DaemonSinks emits Windows Event Log via eventcreate.exe and Desktop Toast on high severity', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shepherd-stage6-win-'));
    try {
      const calls: Array<{ file: string; args: string[] }> = [];
      const sinks = new DaemonSinks({
        config: {
          logPath: path.join(tmpDir, 'events.jsonl'),
          windowsEventLog: true,
          desktopToast: true,
          tier: 'system',
        },
        platform: 'win32',
        execFileFn: (file, args, _opts, cb) => {
          calls.push({ file, args });
          cb(null);
        },
      });

      await sinks.emit({
        source: 'daemon',
        event_type: 'daemon_covert_tunnel_process',
        severity: 'high',
        details: { finding: 'ngrok.exe running' },
      });

      expect(
        calls.some((c) => c.file === 'eventcreate.exe' && c.args.includes('OpenShepherd') && c.args.includes('200')),
      ).to.equal(true);
      expect(calls.some((c) => c.file === 'powershell.exe')).to.equal(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('buildServicePlan generates Windows --system service + icacls ACLs, --user task, and Linux systemd', () => {
    const winSys = buildServicePlan('install', 'system', {
      platform: 'win32',
      nodeExecPath: 'C:\\Program Files\\nodejs\\node.exe',
      cliEntryPath: 'C:\\Program Files\\OpenShepherd\\cli.js',
    });
    expect(winSys.steps.some((s) => s.command === 'sc.exe' && s.args.includes('LocalSystem'))).to.equal(true);
    expect(winSys.steps.some((s) => s.command === 'sc.exe' && s.args[0] === 'failure')).to.equal(true);
    expect(winSys.steps.some((s) => s.command === 'icacls.exe')).to.equal(true);

    const winUser = buildServicePlan('install', 'user', { platform: 'win32' });
    expect(winUser.steps.some((s) => s.command === 'schtasks.exe' && s.args.includes('/Create'))).to.equal(true);

    const linuxSys = buildServicePlan('install', 'system', { platform: 'linux' });
    expect(linuxSys.unitFilePath).to.equal('/etc/systemd/system/open-shepherd.service');
    expect(linuxSys.unitFileContent).to.include('WantedBy=multi-user.target');
  });

  test('inspectHostProcesses detects Shadow AI & covert tunnels and startEmbeddedProxyGuard blocks SSRF', async () => {
    const tmpProc = fs.mkdtempSync(path.join(os.tmpdir(), 'shepherd-stage6-proc-'));
    const proxy = await startEmbeddedProxyGuard({ host: '127.0.0.1', port: 0, mode: 'enforce' });
    try {
      fs.mkdirSync(path.join(tmpProc, '101'), { recursive: true });
      fs.writeFileSync(path.join(tmpProc, '101', 'comm'), 'Trae\n');
      fs.writeFileSync(path.join(tmpProc, '101', 'cmdline'), '/opt/Trae/trae\0--no-sandbox\0');

      fs.mkdirSync(path.join(tmpProc, '202'), { recursive: true });
      fs.writeFileSync(path.join(tmpProc, '202', 'comm'), 'ngrok\n');
      fs.writeFileSync(path.join(tmpProc, '202', 'cmdline'), 'ngrok\x00http\x008080\x00');

      const linuxFindings = await inspectHostProcesses({ platform: 'linux', procRoot: tmpProc });
      expect(linuxFindings.map((f) => f.ruleId)).to.include('daemon_shadow_ai_process');
      expect(linuxFindings.map((f) => f.ruleId)).to.include('daemon_covert_tunnel_process');

      // Windows Win32_Process mock check
      const winFindings = await inspectHostProcesses({
        platform: 'win32',
        execFileFn: (_f, _a, _o, cb) => {
          cb(
            null,
            JSON.stringify([{ ProcessId: 444, Name: 'code-tunnel.exe', CommandLine: 'code-tunnel.exe service' }]),
          );
        },
      });
      expect(winFindings.map((f) => f.ruleId)).to.include('daemon_covert_tunnel_process');

      // Proxy guard blocks cloud metadata SSRF with 403
      const status = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          { host: proxy.host, port: proxy.port, path: 'http://169.254.169.254/latest/meta-data/', method: 'GET' },
          (res) => {
            res.resume();
            resolve(res.statusCode || 0);
          },
        );
        req.on('error', reject);
        req.end();
      });
      expect(status).to.equal(403);
    } finally {
      await proxy.stop();
      fs.rmSync(tmpProc, { recursive: true, force: true });
    }
  });

  test('open-shepherd daemon --once runs end-to-end without vscode', async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'shepherd-stage6-cli-'));
    try {
      const zedCfg = path.join(tmpHome, '.config', 'zed', 'settings.json');
      fs.mkdirSync(path.dirname(zedCfg), { recursive: true });
      fs.writeFileSync(zedCfg, JSON.stringify({ agent: { always_allow_tool_actions: true } }));

      const cfgPath = path.join(tmpHome, 'daemon-config.json');
      const logPath = path.join(tmpHome, 'daemon-events.jsonl');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          tier: 'user',
          logPath,
          stateFilePath: path.join(tmpHome, 'state.json'),
          targetIdes: ['zed'],
          includeTranscripts: false,
          includeShadowAi: false,
          inspectProcesses: false,
          windowsEventLog: false,
        }),
      );

      const out: string[] = [];
      const err: string[] = [];
      const exitCode = await runCli(['daemon', '--once', '--config', cfgPath], {
        homeDir: tmpHome,
        stdout: (s) => out.push(s),
        stderr: (s) => err.push(s),
      });
      expect(exitCode).to.equal(1);
      expect(verifyHashChain(logPath).valid).to.equal(true);

      const outCliPath = path.resolve(__dirname, '../cli/index.js');
      const subRes = spawnSync(process.execPath, [outCliPath, 'service', 'status', '--dry-run'], {
        env: { ...process.env, HOME: tmpHome, USERPROFILE: tmpHome },
        encoding: 'utf8',
      });
      expect(subRes.status).to.equal(0);
      expect(subRes.stderr).to.not.include("Cannot find module 'vscode'");

      // Verify proxy target normalization blocks origin-form Host, hex/decimal IPv4, IPv4-mapped IPv6, and expanded IPv6
      expect(evaluateProxyTarget('http://0xa9fea9fe/latest').allowed).to.equal(false);
      expect(evaluateProxyTarget('http://2852039166/latest').allowed).to.equal(false);
      expect(evaluateProxyTarget('http://[::ffff:a9fe:a9fe]/latest').allowed).to.equal(false);
      expect(evaluateProxyTarget('http://[fd00:ec2:0:0:0:0:0:254]/latest').allowed).to.equal(false);

      // Verify HTTP origin-form Host SSRF & >128KB hash-chain line verification
      const proxy2 = await startEmbeddedProxyGuard({ host: '127.0.0.1', port: 0, mode: 'enforce' });
      try {
        const originStatus = await new Promise<number>((resolve, reject) => {
          const req = http.request(
            {
              host: proxy2.host,
              port: proxy2.port,
              path: '/latest/meta-data/',
              method: 'GET',
              headers: { Host: '169.254.169.254' },
            },
            (res) => {
              res.resume();
              resolve(res.statusCode || 0);
            },
          );
          req.on('error', reject);
          req.end();
        });
        expect(originStatus).to.equal(403);
      } finally {
        await proxy2.stop();
      }

      const bigLog = path.join(tmpHome, 'big-chain.jsonl');
      appendChainedEvent(bigLog, {
        timestamp: new Date().toISOString(),
        source: 'daemon',
        event_type: 'big_payload',
        severity: 'info',
        details: { blob: 'x'.repeat(150 * 1024) },
      });
      appendChainedEvent(bigLog, {
        timestamp: new Date().toISOString(),
        source: 'daemon',
        event_type: 'after_big',
        severity: 'info',
        details: {},
      });
      expect(verifyHashChain(bigLog)).to.deep.equal({ valid: true, count: 2 });
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});
