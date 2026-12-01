import fs from "node:fs";
import path from "node:path";
import { evaluatePreToolUsePayload } from "./index.js";
import type { JurisdictionProfile } from "./types.js";

export { evaluatePreToolUsePayload };

const HOOK_START = "# >>> phiguard-hook >>>";
const HOOK_END = "# <<< phiguard-hook <<<";

export interface InstallGuardOptions {
  cwd?: string;
  git?: boolean;
  claude?: boolean;
  mcp?: boolean;
  dryRun?: boolean;
  profile?: JurisdictionProfile;
}

export interface InstallGuardResult {
  cwd: string;
  dryRun: boolean;
  profile: JurisdictionProfile;
  gitHookPath: string;
  installedGitHook: boolean;
  claudeSettingsPath: string;
  installedClaudeHook: boolean;
  mcpConfigPath: string;
  installedMcpConfig: boolean;
  plannedActions: string[];
}

export interface GuardStatusResult {
  cwd: string;
  gitHookInstalled: boolean;
  claudeHookInstalled: boolean;
  mcpConfigured: boolean;
  gitHookPath: string;
  claudeSettingsPath: string;
  mcpConfigPath: string;
}

interface HookCommand {
  type: string;
  command: string;
}

interface HookMatcherGroup {
  matcher?: string;
  hooks?: HookCommand[];
}

function buildGitHookBlock(profile: JurisdictionProfile): string {
  return [
    HOOK_START,
    `npx --no-install phiguard scan --staged --profile ${profile} --fail-on high`,
    HOOK_END,
  ].join("\n");
}

function upsertHookContent(existing: string, block: string): string {
  if (!existing.trim()) {
    return `#!/bin/sh\n\n${block}\n`;
  }
  const startIdx = existing.indexOf(HOOK_START);
  const endIdx = existing.indexOf(HOOK_END);
  if (startIdx !== -1 && endIdx !== -1 && endIdx >= startIdx) {
    const before = existing.slice(0, startIdx).trimEnd();
    const after = existing.slice(endIdx + HOOK_END.length).trimStart();
    return `${before ? `${before}\n\n` : ""}${block}\n${after ? `\n${after}` : ""}`;
  }
  const normalized = existing.endsWith("\n") ? existing : `${existing}\n`;
  return `${normalized}\n${block}\n`;
}

function readJsonRecord(filePath: string): Record<string, unknown> {
  if (!fs.existsSync(filePath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

export function installGuards(options: InstallGuardOptions = {}): InstallGuardResult {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const enableGit = options.git ?? true;
  const enableClaude = options.claude ?? true;
  const enableMcp = options.mcp ?? true;
  const dryRun = options.dryRun ?? false;
  const profile: JurisdictionProfile = options.profile ?? "all";

  const gitDir = path.join(cwd, ".git");
  const gitHookPath = path.join(gitDir, "hooks", "pre-commit");
  const claudeSettingsPath = path.join(cwd, ".claude", "settings.json");
  const mcpConfigPath = path.join(cwd, ".mcp.json");
  const plannedActions: string[] = [];

  let installedGitHook = false;
  if (enableGit && fs.existsSync(gitDir)) {
    const existingHook = fs.existsSync(gitHookPath) ? fs.readFileSync(gitHookPath, "utf-8") : "";
    const nextHook = upsertHookContent(existingHook, buildGitHookBlock(profile));
    if (!dryRun) {
      fs.mkdirSync(path.dirname(gitHookPath), { recursive: true });
      fs.writeFileSync(gitHookPath, nextHook, "utf-8");
      try {
        fs.chmodSync(gitHookPath, 0o755);
      } catch {
        // Ignore chmod restrictions on Windows.
      }
    }
    installedGitHook = true;
    plannedActions.push(`Configure git pre-commit hook at ${gitHookPath}`);
  }

  let installedClaudeHook = false;
  if (enableClaude) {
    const settings = readJsonRecord(claudeSettingsPath);
    const hooksObj =
      settings.hooks && typeof settings.hooks === "object" && !Array.isArray(settings.hooks)
        ? { ...(settings.hooks as Record<string, unknown>) }
        : {};
    const existingPre = Array.isArray(hooksObj.PreToolUse)
      ? ([...hooksObj.PreToolUse] as HookMatcherGroup[])
      : [];
    const hookCmd = `npx --no-install phiguard guard-check --profile ${profile}`;
    const alreadyPresent = existingPre.some(
      (grp) =>
        Array.isArray(grp.hooks) &&
        grp.hooks.some((h) => typeof h.command === "string" && h.command.includes("phiguard")),
    );
    if (!alreadyPresent) {
      existingPre.push({
        matcher: "Read|Edit|Write|MultiEdit|Bash",
        hooks: [{ type: "command", command: hookCmd }],
      });
    }
    hooksObj.PreToolUse = existingPre;
    settings.hooks = hooksObj;
    if (!dryRun) {
      fs.mkdirSync(path.dirname(claudeSettingsPath), { recursive: true });
      fs.writeFileSync(claudeSettingsPath, `${JSON.stringify(settings, null, 2)}\n`, "utf-8");
    }
    installedClaudeHook = true;
    plannedActions.push(`Register Claude Code PreToolUse hook at ${claudeSettingsPath}`);
  }

  let installedMcpConfig = false;
  if (enableMcp) {
    const mcpDoc = readJsonRecord(mcpConfigPath);
    const servers =
      mcpDoc.mcpServers &&
      typeof mcpDoc.mcpServers === "object" &&
      !Array.isArray(mcpDoc.mcpServers)
        ? { ...(mcpDoc.mcpServers as Record<string, unknown>) }
        : {};
    servers.phiguard = {
      command: "npx",
      args: ["-y", "phiguard", "mcp"],
    };
    mcpDoc.mcpServers = servers;
    if (!dryRun) {
      fs.writeFileSync(mcpConfigPath, `${JSON.stringify(mcpDoc, null, 2)}\n`, "utf-8");
    }
    installedMcpConfig = true;
    plannedActions.push(`Register phiguard MCP server at ${mcpConfigPath}`);
  }

  return {
    cwd,
    dryRun,
    profile,
    gitHookPath,
    installedGitHook,
    claudeSettingsPath,
    installedClaudeHook,
    mcpConfigPath,
    installedMcpConfig,
    plannedActions,
  };
}

export function getGuardStatus(cwd = process.cwd()): GuardStatusResult {
  const absCwd = path.resolve(cwd);
  const gitHookPath = path.join(absCwd, ".git", "hooks", "pre-commit");
  const claudeSettingsPath = path.join(absCwd, ".claude", "settings.json");
  const mcpConfigPath = path.join(absCwd, ".mcp.json");

  const gitHookInstalled =
    fs.existsSync(gitHookPath) && fs.readFileSync(gitHookPath, "utf-8").includes("phiguard scan");
  const claudeSettings = readJsonRecord(claudeSettingsPath);
  const claudePre =
    claudeSettings.hooks &&
    typeof claudeSettings.hooks === "object" &&
    !Array.isArray(claudeSettings.hooks)
      ? (claudeSettings.hooks as Record<string, unknown>).PreToolUse
      : undefined;
  const claudeHookInstalled =
    Array.isArray(claudePre) &&
    (claudePre as HookMatcherGroup[]).some(
      (grp) =>
        Array.isArray(grp.hooks) &&
        grp.hooks.some((h) => typeof h.command === "string" && h.command.includes("phiguard")),
    );
  const mcpDoc = readJsonRecord(mcpConfigPath);
  const mcpConfigured = Boolean(
    mcpDoc.mcpServers &&
      typeof mcpDoc.mcpServers === "object" &&
      !Array.isArray(mcpDoc.mcpServers) &&
      (mcpDoc.mcpServers as Record<string, unknown>).phiguard,
  );

  return {
    cwd: absCwd,
    gitHookInstalled,
    claudeHookInstalled,
    mcpConfigured,
    gitHookPath,
    claudeSettingsPath,
    mcpConfigPath,
  };
}

/**
 * Resolves a file_path referenced by a Claude Code tool payload when it exists inside disk bounds.
 */
export function readToolTargetSnippet(rawStdin: string): string | undefined {
  try {
    const parsed = JSON.parse(rawStdin) as { tool_input?: { file_path?: string } };
    const fp = parsed.tool_input?.file_path;
    if (typeof fp !== "string" || !fp.trim()) return undefined;
    const resolved = path.resolve(fp);
    if (!fs.existsSync(resolved)) return undefined;
    const stat = fs.statSync(resolved);
    if (!stat.isFile() || stat.size > 512 * 1024) return undefined;
    return fs.readFileSync(resolved, "utf-8");
  } catch {
    return undefined;
  }
}
