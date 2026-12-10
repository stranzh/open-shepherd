# Open-Shepherd

[![Supply Chain Security](https://github.com/stranzh/open-shepherd/actions/workflows/supply-chain-security.yml/badge.svg)](https://github.com/stranzh/open-shepherd/actions/workflows/supply-chain-security.yml)
[![Socket Security](https://img.shields.io/badge/Socket.dev-Protected-brightgreen)](https://socket.dev/dashboard)

Universal IDE & AI-agent security monitoring, adapted from [DataDog/IDE-SHEPHERD-extension](https://github.com/DataDog/IDE-SHEPHERD-extension) with **no Datadog lock-in**.

- **VS Code family** (VS Code, Cursor, Windsurf, VSCodium, Antigravity, Trae): `src/` (scoped to `current-ide` by default via `ide-shepherd.globalScanScope`)
- **Host Daemon & Service (Zero VS Code Required)**: `open-shepherd daemon`, `open-shepherd service install --system|--user`, and `open-shepherd scan --extensions`
- **Zed**: [`zed-plugin/zed-mcp-guard.mjs`](zed-plugin/zed-mcp-guard.mjs) (MCP runtime guard & context server) + headless `.zed/*` & `.rules` scanning
- **Neovim (`>= 0.9`)**: [`neovim-plugin/lua/open_shepherd/init.lua`](neovim-plugin/lua/open_shepherd/init.lua)
- **AI CLI & GUI agents (Claude Code, Google Antigravity, Gemini CLI, OpenCode, CodeBuddy, Codex/Copilot CLI)**: [`agent-hooks/shepherd-hook.mjs`](agent-hooks/shepherd-hook.mjs), `open-shepherd bootstrap`, `open-shepherd exec -- <cli>`
- **Visual Studio (Windows)**: `.vs/mcp.json`, `%LOCALAPPDATA%\Microsoft\VisualStudio\`, and MSBuild scanning
- **Universal outputs**: Hash-chained JSONL (`~/.open-shepherd/events.jsonl` or `C:\ProgramData\OpenShepherd\logs\events.jsonl`), Named Pipe / Unix Socket IPC collector, HTTP Webhook, RFC 5424 Syslog, and Windows Event Log

For full setup, event schema, and configuration, see the **[Detailed Wiki](docs/WIKI.md)**.

## Project in pictures
![Visualisation of tool capabilities](docs/open-shepherd-architecture.png)

## License & Attribution

Licensed under **Apache License 2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).  
This project is a fork/adaptation of `DataDog/IDE-SHEPHERD-extension` (Copyright 2025-Present Datadog, Inc.).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
