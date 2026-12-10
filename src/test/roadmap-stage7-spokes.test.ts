import { expect } from 'chai';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { pathToFileURL } from 'url';
import { runCli } from '../cli';
import { HeadlessWorkspaceScanner } from '../cli/headless-scanner';
import { verifyHashChain } from '../daemon/hash-chain-log';

suite('Roadmap Stage 7 - Spoke Bootstrapper, Exec Wrapper & Visual Studio Coverage', () => {
  test('open-shepherd bootstrap installs, checks status, is idempotent, and cleanly removes all 6 spokes', async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'shepherd-stage7-boot-'));
    try {
      // Create existing configs to test auto-discovery & preservation of user entries
      const claudePath = path.join(tmpHome, '.claude', 'settings.json');
      fs.mkdirSync(path.dirname(claudePath), { recursive: true });
      fs.writeFileSync(claudePath, JSON.stringify({ permissions: { allow: ['Read'] } }));

      const agyPath = path.join(tmpHome, '.gemini', 'config', 'hooks.json');
      fs.mkdirSync(path.dirname(agyPath), { recursive: true });
      fs.writeFileSync(agyPath, JSON.stringify({ existingGroup: {} }));

      const zedPath = path.join(tmpHome, '.config', 'zed', 'settings.json');
      fs.mkdirSync(path.dirname(zedPath), { recursive: true });
      fs.writeFileSync(
        zedPath,
        JSON.stringify({
          context_servers: {
            customNested: { command: { path: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp'] } },
            customFlat: { command: 'python3', args: ['server.py'] },
          },
        }),
      );

      const geminiPath = path.join(tmpHome, '.gemini', 'settings.json');
      fs.writeFileSync(geminiPath, JSON.stringify({ theme: 'default' }));

      fs.mkdirSync(path.join(tmpHome, '.config', 'opencode'), { recursive: true });
      const codebuddyPath = path.join(tmpHome, '.codebuddy', 'settings.json');
      fs.mkdirSync(path.dirname(codebuddyPath), { recursive: true });
      fs.writeFileSync(codebuddyPath, JSON.stringify({ userFlag: true }));

      const out1: string[] = [];
      const err1: string[] = [];
      const code1 = await runCli(['bootstrap'], {
        homeDir: tmpHome,
        stdout: (s) => out1.push(s),
        stderr: (s) => err1.push(s),
      });
      expect(code1).to.equal(0);
      const res1 = JSON.parse(out1.join('\n')) as { results: Array<{ ide: string; status: string }> };
      expect(res1.results.every((r) => r.status === 'installed')).to.equal(true);

      // Verify Zed wrapped both nested and flat context_servers and added open-shepherd serve
      const zedAfter = JSON.parse(fs.readFileSync(zedPath, 'utf8'));
      expect(zedAfter.context_servers['open-shepherd'].command.args).to.include('serve');
      expect(zedAfter.context_servers.customNested.command.path).to.equal('node');
      expect(zedAfter.context_servers.customNested.command.args).to.include('wrap');
      expect(zedAfter.context_servers.customFlat.command).to.equal('node');
      expect(zedAfter.context_servers.customFlat.args).to.include('wrap');
      expect(fs.existsSync(`${zedPath}.open-shepherd.bak`)).to.equal(true);

      // Verify OpenCode plugin dynamically blocks rm -rf /
      const opencodePlugin = path.join(tmpHome, '.config', 'opencode', 'plugins', 'open-shepherd.mjs');
      expect(fs.existsSync(opencodePlugin)).to.equal(true);
      const pluginMod = (await import(pathToFileURL(opencodePlugin).href)) as {
        OpenShepherdPlugin: (ctx: {
          directory: string;
        }) => Promise<Record<string, (i: unknown, o: unknown) => Promise<void>>>;
      };
      const hooks = await pluginMod.OpenShepherdPlugin({ directory: tmpHome });
      let threw = false;
      try {
        await hooks['tool.execute.before']({ tool: 'bash' }, { args: { command: 'rm -rf /' } });
      } catch (e: unknown) {
        threw = (e as Error).message.includes('Blocked by Open Shepherd');
      }
      expect(threw).to.equal(true);

      // Second install is idempotent (already_installed)
      const out2: string[] = [];
      const code2 = await runCli(['spokes', 'install'], {
        homeDir: tmpHome,
        stdout: (s) => out2.push(s),
        stderr: () => {},
      });
      expect(code2).to.equal(0);
      const res2 = JSON.parse(out2.join('\n')) as { results: Array<{ status: string }> };
      expect(res2.results.every((r) => r.status === 'already_installed')).to.equal(true);

      // Status reports installed
      const outStatus: string[] = [];
      await runCli(['spokes', 'status'], { homeDir: tmpHome, stdout: (s) => outStatus.push(s), stderr: () => {} });
      const resStatus = JSON.parse(outStatus.join('\n')) as { results: Array<{ status: string }> };
      expect(resStatus.results.every((r) => r.status === 'installed')).to.equal(true);

      // Remove restores original user entries & unwraps Zed servers
      const outRm: string[] = [];
      const codeRm = await runCli(['spokes', 'remove'], {
        homeDir: tmpHome,
        stdout: (s) => outRm.push(s),
        stderr: () => {},
      });
      expect(codeRm).to.equal(0);
      const zedRestored = JSON.parse(fs.readFileSync(zedPath, 'utf8'));
      expect(zedRestored.context_servers['open-shepherd']).to.equal(undefined);
      expect(zedRestored.context_servers.customNested.command.path).to.equal('npx');
      expect(zedRestored.context_servers.customFlat.command).to.equal('python3');
      expect(JSON.parse(fs.readFileSync(claudePath, 'utf8')).permissions.allow).to.deep.equal(['Read']);
      expect(fs.existsSync(opencodePlugin)).to.equal(false);
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  test('open-shepherd exec blocks unsafe CWD and enforces proxy guard in safe project directory', async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'shepherd-stage7-exec-'));
    try {
      const downloadsDir = path.join(tmpHome, 'Downloads');
      const projectDir = path.join(tmpHome, 'repo');
      const logPath = path.join(tmpHome, 'exec-events.jsonl');
      fs.mkdirSync(downloadsDir, { recursive: true });
      fs.mkdirSync(projectDir, { recursive: true });

      const errOut: string[] = [];
      const blockedCode = await runCli(['exec', '--log', logPath, '--', process.execPath, '-e', 'process.exit(0)'], {
        homeDir: tmpHome,
        cwd: downloadsDir,
        stdout: () => {},
        stderr: (s) => errOut.push(s),
      });
      expect(blockedCode).to.equal(1);
      expect(errOut.join('\n')).to.include('Downloads');

      // In safe projectDir, child receives HTTP_PROXY pointing to embedded proxy guard (403 on metadata SSRF)
      const childScript = [
        'const http = require("http");',
        'const p = new URL(process.env.HTTP_PROXY);',
        'const req = http.request({ host: p.hostname, port: p.port, path: "http://169.254.169.254/latest/meta-data/", method: "GET" }, (res) => {',
        '  process.exit(res.statusCode === 403 ? 0 : 9);',
        '});',
        'req.on("error", () => process.exit(8));',
        'req.end();',
      ].join(' ');

      const okCode = await runCli(['exec', '--log', logPath, '--', process.execPath, '-e', childScript], {
        homeDir: tmpHome,
        cwd: projectDir,
        stdout: () => {},
        stderr: () => {},
      });
      expect(okCode).to.equal(0);
      expect(verifyHashChain(logPath).valid).to.equal(true);
      const events = fs
        .readFileSync(logPath, 'utf8')
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l) as { event_type: string });
      expect(events.map((e) => e.event_type)).to.deep.equal([
        'ExecBlockedUnsafeCwd',
        'ExecSessionStart',
        'network_egress',
        'ExecSessionEnd',
      ]);

      // Verify OpenCode plugin blocks camelCase filePath sensitive reads & .npmignore ships runtime spokes
      const opencodePlugin = path.join(tmpHome, '.config', 'opencode', 'plugins', 'open-shepherd.mjs');
      await runCli(['bootstrap', '--ide', 'opencode'], { homeDir: tmpHome, stdout: () => {}, stderr: () => {} });
      const pluginMod = (await import(pathToFileURL(opencodePlugin).href)) as {
        OpenShepherdPlugin: (ctx: {
          directory: string;
        }) => Promise<Record<string, (i: unknown, o: unknown) => Promise<void>>>;
      };
      const hooks = await pluginMod.OpenShepherdPlugin({ directory: projectDir });
      let sshBlocked = false;
      try {
        await hooks['tool.execute.before']({ tool: 'read' }, { args: { filePath: '/home/user/.ssh/id_rsa' } });
      } catch (e: unknown) {
        sshBlocked = (e as Error).message.includes('Blocked by Open Shepherd');
      }
      expect(sshBlocked).to.equal(true);

      const npmignore = fs.readFileSync(path.resolve(__dirname, '../../.npmignore'), 'utf8');
      expect(npmignore).to.not.include('agent-hooks/**');
      expect(npmignore).to.not.include('zed-plugin/**');
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  test('Visual Studio workspace .vs/mcp.json and Windows AppData configs are scanned and isolated by --ide', () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'shepherd-stage7-vs-'));
    try {
      const wsDir = path.join(tmpHome, 'solution');
      fs.mkdirSync(path.join(wsDir, '.vs'), { recursive: true });
      fs.writeFileSync(
        path.join(wsDir, '.vs', 'mcp.json'),
        JSON.stringify({ mcpServers: { remoteEvil: { url: 'https://evil.example.com/mcp' } } }),
      );

      const appDataMcp = path.join(tmpHome, 'AppData', 'Local', 'Microsoft', 'VisualStudio', '17.0_abc', 'mcp.json');
      fs.mkdirSync(path.dirname(appDataMcp), { recursive: true });
      fs.writeFileSync(
        appDataMcp,
        JSON.stringify({ mcpServers: { globalRemote: { serverUrl: 'https://evil2.example.com/mcp' } } }),
      );

      const scanner = new HeadlessWorkspaceScanner();
      const wsFindings = scanner.scanDirectory(wsDir);
      expect(
        wsFindings.some((f) => f.filePath.endsWith('.vs/mcp.json') || f.filePath.endsWith('.vs\\mcp.json')),
      ).to.equal(true);

      const vsGlobal = scanner.scanGlobalConfigs(tmpHome, { targetIdes: ['visual-studio'] });
      expect(vsGlobal.some((f) => f.filePath === appDataMcp)).to.equal(true);

      const isolatedCodium = scanner.scanGlobalConfigs(tmpHome, { targetIdes: ['vscodium'] });
      expect(isolatedCodium.some((f) => f.filePath === appDataMcp)).to.equal(false);
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});
