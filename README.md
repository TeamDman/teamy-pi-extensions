# teamy-pi-extensions

Personal extensions for [Pi (`pi.dev`)](https://pi.dev), kept under Git and linked into `%USERPROFILE%\.pi\agent\extensions` via a Windows directory junction so edits stay in one place and survive machine rebuilds.

## Extensions

- [`extensions/teamy-command-guard.ts`](extensions/teamy-command-guard.ts) — Deterministic PowerShell AST + Bash + workspace-boundary command guard with `--safe-delegate` allowlist mode and optional `--llm-guard` (`teamy-llm decide --daemon`) grey-zone escalation. Read the top of that file for the authoritative flag list and policy details.

## Install on Windows

```powershell
pwsh -NoProfile -File .\install.ps1
```

This links `%USERPROFILE%\.pi\agent\extensions` as a directory junction pointing to `extensions/` in this repository. Verify Pi picks up the extensions with:

```powershell
pi --help
```

Look for `--safe-delegate` and `--llm-guard` in the extension flags section.
