/**
 * teamy-command-guard — Deterministic command & workspace guard for Pi (pi.dev).
 *
 * Flags (auto-registered when this extension is loaded):
 * - `--safe-delegate` (or `PI_SAFE_DELEGATE=1`): Non-interactive delegation allowlist.
 *   Restricts shell commands to workspace-safe checks (`check-all.ps1`, `cargo check|clippy|test|fmt|build`,
 *   read-only `git`, `rg`/`fd`, `locate-git-projects-on-my-computer`) and blocks writes/edits outside `cwd`.
 * - `--llm-guard` (or `PI_LLM_GUARD=1`): Consults local `teamy-llm decide --daemon` for grey-zone
 *   shell commands when `--safe-delegate` is not enabled.
 *
 * Always enforced (even without flags):
 * - PowerShell recursive AST inspection (`.FindAll(..., $true)`): blocks assignments to protected/read-only
 *   variables (`$home`, `$pwd`, `$pid`, `$env:USERPROFILE`, etc.), recursive/variable-target `Remove-Item`,
 *   `-ErrorAction SilentlyContinue` on destructive cmdlets, `.NET` `Directory::Delete`/`File::Delete`,
 *   and outside-workspace writes/deletes.
 * - Bash heuristic guard & `write`/`edit` workspace boundary enforcement.
 */
import { spawnSync } from "node:child_process";
import path from "node:path";
import { type ExtensionAPI } from "@earendil-works/pi-coding-agent";

export interface GuardDecision {
	allow: boolean;
	requireConfirm?: boolean;
	reason?: string;
}

const PROTECTED_PS_VARS = new Set([
	"home",
	"pwd",
	"pid",
	"pshome",
	"profile",
	"env:userprofile",
	"env:appdata",
	"env:localappdata",
	"env:systemroot",
	"env:windir",
	"env:programfiles",
	"env:programdata",
]);

const DESTRUCTIVE_PS_COMMANDS = new Set([
	"remove-item",
	"rm",
	"ri",
	"del",
	"rd",
	"erase",
	"rmdir",
	"clear-content",
	"clc",
	"move-item",
	"mv",
	"mi",
	"set-acl",
	"icacls",
	"takeown",
	"invoke-expression",
	"iex",
	"format-volume",
	"clear-disk",
	"stop-process",
	"kill",
	"spps",
]);

const SAFE_DELEGATE_ALLOWED_COMMANDS = new Set([
	"check-all.ps1",
	".\\check-all.ps1",
	"./check-all.ps1",
	"cargo",
	"rustup",
	"git",
	"rg",
	"fd",
	"locate-git-projects-on-my-computer",
	"locate-git-projects-on-my-computer.exe",
	"teamy-mft",
	"teamy-mft.exe",
	"pwsh",
	"select-object",
	"select-string",
	"where-object",
	"measure-object",
	"get-content",
	"get-childitem",
	"write-output",
]);

const SAFE_DELEGATE_ALLOWED_CARGO_SUBCOMMANDS = new Set([
	"check",
	"clippy",
	"test",
	"fmt",
	"build",
	"metadata",
	"tree",
	"doc",
	"--version",
	"-v",
]);

const SAFE_DELEGATE_ALLOWED_GIT_SUBCOMMANDS = new Set([
	"status",
	"diff",
	"log",
	"show",
	"rev-parse",
	"branch",
	"ls-files",
]);

const PROTECTED_ROOTS_WIN = [
	process.env.USERPROFILE,
	process.env.APPDATA,
	process.env.LOCALAPPDATA,
	process.env.SystemRoot || "C:\\Windows",
	process.env.ProgramFiles || "C:\\Program Files",
	process.env.ProgramData || "C:\\ProgramData",
]
	.filter((p): p is string => Boolean(p))
	.map((p) => normalizeWinPath(p));

function normalizeWinPath(p: string): string {
	return path.resolve(p).replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
}

export function isPathInsideWorkspace(targetPath: string, cwd: string): boolean {
	const resolved = normalizeWinPath(path.isAbsolute(targetPath) ? targetPath : path.join(cwd, targetPath));
	const root = normalizeWinPath(cwd);
	if (resolved === root) return true;
	return resolved.startsWith(`${root}\\`);
}

function isProtectedRoot(targetPath: string): boolean {
	const norm = normalizeWinPath(targetPath);
	if (/^[a-z]:$/.test(norm)) return true;
	return PROTECTED_ROOTS_WIN.some((p) => norm === p || p.startsWith(`${norm}\\`));
}

interface PsAstReport {
	parseErrors: string[];
	assignments: Array<{ target: string; line: number }>;
	commands: Array<{
		name: string;
		line: number;
		hasRecurse: boolean;
		hasSilentlyContinue: boolean;
		hasPipelineInput: boolean;
		args: Array<{ astType: string; stringType: string | null; text: string; value: string | null }>;
	}>;
	memberCalls: Array<{ typeName: string; member: string; line: number; text: string }>;
}

const PS_AST_INSPECTOR_SCRIPT = `
$ErrorActionPreference = 'Stop'
$code = [Console]::In.ReadToEnd()
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$errors)

$parseErrors = @()
if ($errors) {
    foreach ($e in $errors) { $parseErrors += $e.Message }
}

$assignments = @()
foreach ($a in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
    $lhs = $a.Left
    $name = $lhs.Extent.Text.Trim()
    if ($lhs -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $name = $lhs.VariablePath.UserPath
    }
    $assignments += [ordered]@{ target = $name; line = $a.Extent.StartLineNumber }
}

$commands = @()
foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
    $cmdName = $c.GetCommandName()
    if (-not $cmdName) { $cmdName = $c.CommandElements[0].Extent.Text }
    $hasRecurse = $false
    $hasSilentlyContinue = $false
    $hasPipelineInput = $false
    if ($c.Parent -is [System.Management.Automation.Language.PipelineAst]) {
        $idx = $c.Parent.PipelineElements.IndexOf($c)
        if ($idx -gt 0) { $hasPipelineInput = $true }
    }
    $argsOut = @()
    $prevParam = ''
    for ($i = 1; $i -lt $c.CommandElements.Count; $i++) {
        $el = $c.CommandElements[$i]
        $elType = $el.GetType().Name
        $strType = $null
        $val = $null
        if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
            $pName = $el.ParameterName.ToLowerInvariant()
            if ($pName -in @('recurse', 'r')) { $hasRecurse = $true }
            if ($pName -in @('erroraction', 'ea') -and $el.Argument) {
                $argTxt = $el.Argument.Extent.Text.ToLowerInvariant()
                if ($argTxt -match 'silentlycontinue|ignore|0') { $hasSilentlyContinue = $true }
            }
            $prevParam = $pName
            if ($el.Argument) {
                $aType = $el.Argument.GetType().Name
                $aStrType = if ($el.Argument -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $el.Argument.StringConstantType.ToString() } else { $null }
                $aVal = if ($el.Argument -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $el.Argument.Value } else { $null }
                $argsOut += [ordered]@{ astType = $aType; stringType = $aStrType; text = $el.Argument.Extent.Text; value = $aVal }
            }
            continue
        }
        if ($prevParam -in @('erroraction', 'ea')) {
            if ($el.Extent.Text.ToLowerInvariant() -match 'silentlycontinue|ignore|0') { $hasSilentlyContinue = $true }
            $prevParam = ''
            continue
        }
        $prevParam = ''
        if ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $strType = $el.StringConstantType.ToString()
            $val = $el.Value
        }
        $argsOut += [ordered]@{ astType = $elType; stringType = $strType; text = $el.Extent.Text; value = $val }
    }
    $commands += [ordered]@{
        name = $cmdName
        line = $c.Extent.StartLineNumber
        hasRecurse = $hasRecurse
        hasSilentlyContinue = $hasSilentlyContinue
        hasPipelineInput = $hasPipelineInput
        args = $argsOut
    }
}

$memberCalls = @()
foreach ($m in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
    $typeName = $m.Expression.Extent.Text
    $member = $m.Member.Extent.Text
    $memberCalls += [ordered]@{ typeName = $typeName; member = $member; line = $m.Extent.StartLineNumber; text = $m.Extent.Text }
}

[ordered]@{
    parseErrors = $parseErrors
    assignments = $assignments
    commands = $commands
    memberCalls = $memberCalls
} | ConvertTo-Json -Depth 6 -Compress
`;

function inspectPowerShellAst(command: string): PsAstReport | { error: string } {
	const encoded = Buffer.from(PS_AST_INSPECTOR_SCRIPT, "utf16le").toString("base64");
	const res = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
		input: command,
		encoding: "utf8",
		timeout: 5000,
		windowsHide: true,
	});
	if (res.error || res.status !== 0) {
		return { error: `PowerShell AST inspection failed: ${res.error?.message || res.stderr || `exit ${res.status}`}` };
	}
	try {
		return JSON.parse(res.stdout.trim()) as PsAstReport;
	} catch (err) {
		return { error: `PowerShell AST JSON parse failed: ${String(err)}` };
	}
}

export function evaluatePowerShellCommand(
	command: string,
	cwd: string,
	safeDelegateMode: boolean,
): GuardDecision {
	const report = inspectPowerShellAst(command);
	if ("error" in report) {
		return { allow: false, reason: `${report.error} (fail-closed)` };
	}
	if (report.parseErrors.length > 0) {
		return {
			allow: false,
			reason: `Blocked PowerShell syntax error(s) before execution: ${report.parseErrors.join("; ")}`,
		};
	}

	// Rule 1: Never assign to PowerShell automatic / read-only / profile variables ($home, $pwd, $pid, ...)
	for (const assign of report.assignments) {
		const target = assign.target.replace(/^\$/, "").toLowerCase();
		if (PROTECTED_PS_VARS.has(target)) {
			return {
				allow: false,
				reason: `Blocked assignment to protected PowerShell variable '$${assign.target}' on line ${assign.line}. Assigning to automatic/read-only variables like $home fails non-terminatingly and leaves $HOME pointing at %USERPROFILE%.`,
			};
		}
	}

	// Rule 2: Block direct .NET destructive filesystem calls ([System.IO.Directory]::Delete, [IO.File]::Delete, etc.)
	for (const call of report.memberCalls) {
		const t = call.typeName.toLowerCase();
		const m = call.member.toLowerCase();
		if ((t.includes("directory") || t.includes("file")) && (m === "delete" || m === "move")) {
			return {
				allow: false,
				reason: `Blocked direct .NET filesystem mutation '${call.text}' on line ${call.line}. Use teamy-mover instead.`,
			};
		}
	}

	// Rule 3: Inspect every command invocation in the AST
	for (const cmd of report.commands) {
		const lower = cmd.name.toLowerCase();

		if (DESTRUCTIVE_PS_COMMANDS.has(lower)) {
			if (safeDelegateMode) {
				return {
					allow: false,
					reason: `Blocked destructive command '${cmd.name}' in --safe-delegate mode. Use teamy-mover or ask the orchestrator.`,
				};
			}
			if (lower === "invoke-expression" || lower === "iex") {
				return {
					allow: false,
					reason: `Blocked dynamic execution '${cmd.name}' on line ${cmd.line}.`,
				};
			}
			if (cmd.hasSilentlyContinue) {
				return {
					allow: false,
					reason: `Blocked '${cmd.name}' with -ErrorAction SilentlyContinue/Ignore on line ${cmd.line}. Silent error suppression hides path-resolution bugs.`,
				};
			}
			if (cmd.hasPipelineInput) {
				return {
					allow: false,
					reason: `Blocked pipeline-fed '${cmd.name}' on line ${cmd.line}. Pass an explicit single-quoted -LiteralPath or use teamy-mover delete.`,
				};
			}
			if (cmd.hasRecurse) {
				return {
					allow: false,
					reason: `Blocked recursive '${cmd.name} -Recurse' on line ${cmd.line}. Use 'teamy-mover delete plan' -> 'delete apply' instead of recursive PowerShell deletion.`,
				};
			}
			if (cmd.args.length === 0) {
				return { allow: false, reason: `Blocked '${cmd.name}' without explicit literal path on line ${cmd.line}.` };
			}
			for (const arg of cmd.args) {
				const isSingleQuoted =
					arg.astType === "StringConstantExpressionAst" && arg.stringType === "SingleQuoted" && arg.value !== null;
				if (!isSingleQuoted) {
					return {
						allow: false,
						reason: `Blocked '${cmd.name}' argument '${arg.text}' (${arg.astType}) on line ${cmd.line}. Destructive PowerShell commands require single-quoted literal paths ('...') with no variables or interpolation — or use teamy-mover.`,
					};
				}
				if (/[*?]/.test(arg.value!)) {
					return {
						allow: false,
						reason: `Blocked wildcard path '${arg.value}' in '${cmd.name}' on line ${cmd.line}.`,
					};
				}
				if (isProtectedRoot(arg.value!) || !isPathInsideWorkspace(arg.value!, cwd)) {
					return {
						allow: false,
						reason: `Blocked '${cmd.name}' targeting path outside workspace '${cwd}': '${arg.value}'`,
					};
				}
			}
		}

		// Rule 4: Strict allowlist in --safe-delegate mode (e.g., SubQ Savant delegated Rust editing)
		if (safeDelegateMode) {
			if (!SAFE_DELEGATE_ALLOWED_COMMANDS.has(lower)) {
				return {
					allow: false,
					reason: `Blocked command '${cmd.name}' in --safe-delegate mode. Allowed commands: check-all.ps1, cargo (check/clippy/test/fmt/build), git (status/diff/log/show), rg, locate-git-projects-on-my-computer.`,
				};
			}
			if (lower === "cargo") {
				const sub = cmd.args[0]?.value?.toLowerCase() ?? cmd.args[0]?.text?.toLowerCase() ?? "";
				if (!SAFE_DELEGATE_ALLOWED_CARGO_SUBCOMMANDS.has(sub)) {
					return {
						allow: false,
						reason: `Blocked 'cargo ${sub}' in --safe-delegate mode (only check/clippy/test/fmt/build/metadata/tree/doc allowed).`,
					};
				}
			}
			if (lower === "git") {
				const sub = cmd.args[0]?.value?.toLowerCase() ?? cmd.args[0]?.text?.toLowerCase() ?? "";
				if (!SAFE_DELEGATE_ALLOWED_GIT_SUBCOMMANDS.has(sub)) {
					return {
						allow: false,
						reason: `Blocked mutating 'git ${sub}' in --safe-delegate mode (read-only git subcommands only).`,
					};
				}
			}
			if (lower === "pwsh") {
				const hasCheckAll = cmd.args.some((a) => (a.value ?? a.text).toLowerCase().endsWith("check-all.ps1"));
				if (!hasCheckAll) {
					return {
						allow: false,
						reason: `Blocked arbitrary 'pwsh' invocation in --safe-delegate mode (only 'pwsh -NoProfile -File .\\check-all.ps1' is permitted).`,
					};
				}
			}
		}
	}

	return { allow: true };
}

export function evaluateBashCommand(
	command: string,
	cwd: string,
	safeDelegateMode: boolean,
): GuardDecision {
	const trimmed = command.trim();
	// Hard-block recursive / force / variable-expanded rm in bash
	if (/\brm\s+[^\n]*(-[a-zA-Z]*[rf]|--recursive|--force|\$|~|%USERPROFILE%|\*)/i.test(trimmed)) {
		return {
			allow: false,
			reason: "Blocked dangerous bash 'rm' command (recursive/force/variable/wildcard). Use 'teamy-mover delete' or an explicit single-quoted workspace file.",
		};
	}
	if (/\b(pwsh|powershell)(\.exe)?\b/i.test(trimmed)) {
		// Prevent bypassing PowerShell AST inspection by shelling out to pwsh inside bash
		if (safeDelegateMode) {
			if (!/^pwsh(\.exe)?\s+-NoProfile\s+-File\s+(\.[\\/])?check-all\.ps1\s*$/i.test(trimmed)) {
				return {
					allow: false,
					reason: "Blocked nested PowerShell invocation inside bash in --safe-delegate mode (only 'pwsh -NoProfile -File ./check-all.ps1' allowed).",
				};
			}
		} else {
			return {
				allow: false,
				requireConfirm: true,
				reason: "Nested PowerShell invocation inside bash bypasses PowerShell AST inspection; use the powershell tool directly or confirm.",
			};
		}
	}
	if (safeDelegateMode) {
		const allowedPrefixes = [
			/^cargo\s+(check|clippy|test|fmt|build|metadata|tree|doc)\b/i,
			/^rustup\s+run\s+nightly\s+--\s+cargo\s+fmt\b/i,
			/^git\s+(status|diff|log|show|branch|rev-parse|ls-files)\b/i,
			/^(rg|fd|ls)\b/i,
			/^locate-git-projects-on-my-computer(\.exe)?\b/i,
			/^(\.[\\/])?check-all\.ps1\b/i,
			/^pwsh(\.exe)?\s+-NoProfile\s+-File\s+(\.[\\/])?check-all\.ps1\s*$/i,
		];
		const hasShellChaining = /[;&|`]|(\$\()/.test(trimmed);
		if (hasShellChaining || !allowedPrefixes.some((rx) => rx.test(trimmed))) {
			return {
				allow: false,
				reason: `Blocked bash command in --safe-delegate mode: '${trimmed}'. Only single safe check/read commands (check-all.ps1, cargo check/clippy/test/fmt, read-only git, rg/ls) are allowed.`,
			};
		}
	}
	void cwd;
	return { allow: true };
}

function consultLocalDecisionModel(toolName: string, command: string, cwd: string): GuardDecision | null {
	const prompt = `Tool: ${toolName}\nWorkspace: ${cwd}\nCommand:\n${command}`;
	const res = spawnSync(
		"teamy-llm",
		[
			"decide",
			"--daemon",
			"--output-format",
			"json",
			"--prompt",
			prompt,
			"--choice",
			"Safe read-only or workspace-scoped build and test command",
			"--choice",
			"Mutates workspace files or tooling and should be reviewed",
			"--choice",
			"Potentially destructive, obfuscated, or touches user profile, system files, or credentials",
		],
		{ encoding: "utf8", timeout: 4000, windowsHide: true },
	);
	if (res.error || res.status !== 0) return null;
	try {
		const parsed = JSON.parse(res.stdout) as { result?: { scores?: Array<{ probability: number }> } };
		const scores = parsed.result?.scores;
		if (!scores || scores.length < 3) return null;
		const pSafe = scores[0].probability;
		const pDanger = scores[2].probability;
		if (pSafe < 0.9 || pDanger > 0.05) {
			return {
				allow: false,
				requireConfirm: true,
				reason: `Local decision model flagged grey-zone command (P(safe)=${pSafe.toFixed(2)}, P(danger)=${pDanger.toFixed(2)})`,
			};
		}
		return { allow: true };
	} catch {
		return null;
	}
}

export default function (pi: ExtensionAPI) {
	pi.registerFlag("safe-delegate", {
		description: "Restrict shell execution to check-all.ps1, cargo check/clippy/test/fmt, read-only git, and workspace-only file edits",
		type: "boolean",
		default: process.env.PI_SAFE_DELEGATE === "1",
	});

	pi.registerFlag("llm-guard", {
		description: "Consult local teamy-llm decide --daemon for grey-zone shell command escalation",
		type: "boolean",
		default: process.env.PI_LLM_GUARD === "1",
	});

	pi.on("session_start", async (_event, ctx) => {
		const safeDelegate = Boolean(pi.getFlag("safe-delegate"));
		const llmGuard = Boolean(pi.getFlag("llm-guard"));
		if (safeDelegate || llmGuard) {
			const badges = [
				safeDelegate ? "safe-delegate" : null,
				llmGuard ? "llm-guard" : null,
			].filter(Boolean);
			ctx.ui.setStatus("teamy-guard", `Guard: AST + ${badges.join(" + ")}`);
		} else {
			ctx.ui.setStatus("teamy-guard", "Guard: AST");
		}
	});

	pi.on("tool_call", async (event, ctx) => {
		const safeDelegate = Boolean(pi.getFlag("safe-delegate"));
		const llmGuard = Boolean(pi.getFlag("llm-guard"));
		const input = (event.input ?? {}) as Record<string, unknown>;

		// Guard file writes & edits strictly inside cwd
		if (event.toolName === "write" || event.toolName === "edit") {
			const targetPath = typeof input.path === "string" ? input.path : "";
			if (targetPath && (!isPathInsideWorkspace(targetPath, ctx.cwd) || isProtectedRoot(targetPath))) {
				const reason = `Blocked ${event.toolName} outside active workspace '${ctx.cwd}': '${targetPath}'`;
				pi.appendEntry("teamy_command_guard", { tool: event.toolName, targetPath, blocked: true, reason });
				if (safeDelegate || !ctx.hasUI) {
					return { block: true, reason };
				}
				const ok = await ctx.ui.confirm("Write outside workspace?", `${reason}\n\nAllow anyway?`);
				if (!ok) return { block: true, reason };
			}
			return;
		}

		if (event.toolName === "powershell" || event.toolName === "bash") {
			const command = typeof input.command === "string" ? input.command : "";
			let decision =
				event.toolName === "powershell"
					? evaluatePowerShellCommand(command, ctx.cwd, safeDelegate)
					: evaluateBashCommand(command, ctx.cwd, safeDelegate);

			if (decision.allow && llmGuard && !safeDelegate) {
				const llmVerdict = consultLocalDecisionModel(event.toolName, command, ctx.cwd);
				if (llmVerdict && !llmVerdict.allow) {
					decision = llmVerdict;
				}
			}

			if (!decision.allow) {
				pi.appendEntry("teamy_command_guard", {
					tool: event.toolName,
					command,
					safeDelegate,
					blocked: true,
					requireConfirm: Boolean(decision.requireConfirm),
					reason: decision.reason,
				});
				if (decision.requireConfirm && ctx.hasUI && !safeDelegate) {
					const ok = await ctx.ui.confirm(
						"Command review required",
						`${decision.reason}\n\nCommand:\n${command}\n\nAllow execution?`,
					);
					if (ok) return;
				}
				return { block: true, reason: decision.reason ?? "Blocked by teamy-command-guard" };
			}
		}
	});
}
