import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { getGuardStatus, installGuards, readToolTargetSnippet } from "./guard.js";
import {
  APP_VERSION,
  buildMultiFileReport,
  deidentify,
  evaluatePreToolUsePayload,
  formatComplianceBadgeMarkdown,
  formatScanJson,
  formatScanJunit,
  formatScanMarkdown,
  formatScanSarif,
  listRules,
  reidentify,
  scan,
  validateFhirHipaa,
} from "./index.js";
import { startMcpServer } from "./mcp-server.js";
import type {
  DeidentifyMode,
  FileScanResult,
  InputFormat,
  JurisdictionProfile,
  Severity,
  TokenVaultData,
} from "./types.js";

const IGNORED_DIRS = new Set(["node_modules", ".git", "dist", "coverage", ".venv", "__pycache__"]);
const SCANNABLE_EXTS = new Set([
  ".json",
  ".ndjson",
  ".hl7",
  ".xml",
  ".ncpdp",
  ".cda",
  ".ccda",
  ".x12",
  ".edi",
  ".837",
  ".835",
  ".astm",
  ".lis",
  ".odm",
  ".omop",
  ".openehr",
  ".e2b",
  ".icsr",
  ".phenopacket",
  ".djson",
  ".vcf",
  ".ped",
  ".fam",
  ".sam",
  ".maf",
  ".mztab",
  ".bioc",
  ".i2b2",
  ".pdo",
  ".sdrf",
  ".mzid",
  ".mzml",
  ".pepxml",
  ".mgf",
  ".mzxml",
  ".protxml",
  ".gff3",
  ".txt",
  ".md",
  ".csv",
  ".tsv",
  ".log",
  ".ts",
  ".js",
  ".py",
  ".fhir",
]);

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function printHelp(): void {
  console.log(`phiguard v${APP_VERSION} — Zero-dependency Clinical PHI De-identification, FHIR/HL7v2/C-CDA/ATNA/NCPDP/X12/ASTM/ODM/Dataset-JSON/REDCap/VCF/PED/SAM/OMOP/openEHR/E2B/Phenopackets/VN-XML4750 Guardrail & MCP Server

Usage:
  phiguard scan [path...]         Audit files/directories for unredacted PHI (0 network calls)
  phiguard clean <file>           De-identify or pseudonymize clinical text/FHIR/HL7v2/C-CDA/ATNA/NCPDP/X12/ASTM/ODM/Dataset-JSON/REDCap/VCF/PED/SAM/OMOP/openEHR/E2B/Phenopackets/VN-XML/CSV
  phiguard clean-dir <in-dir>     Batch-deidentify a folder of clinical files sharing one TokenVault
  phiguard reidentify <file>      Restore pseudonymized text from --vault <vault.json>
  phiguard validate <file>      Validate FHIR R4/R5 structure + HIPAA Safe Harbor compliance
  phiguard guard <install|status> Install git pre-commit, Claude PreToolUse & .mcp.json guards
  phiguard guard-check          Stdin Claude Code PreToolUse hook evaluator (exits 2 on PHI)
  phiguard rules                List built-in PHI compliance detectors
  phiguard mcp                  Start stdio JSON-RPC 2.0 MCP server for Claude / Cursor / Codex

Options:
  --profile <hipaa|vn-byt|jp-appi|all>   Jurisdiction compliance profile (default: all)
  --mode <redact|pseudonymize|date-shift> Transformation mode for 'clean' (default: pseudonymize)
  --format <auto|text|fhir|fhir-ndjson|hl7v2|cda|atna|beacon|edifact|maf|mztab|bioc|i2b2|sdrf|mzid|mzml|pepxml|mgf|mzxml|protxml|gff3|ncpdp|x12|astm|odm|dataset-json|redcap|vcf|ped|sam|omop|openehr|e2b|phenopacket|vn-xml|csv> Override auto-detected format
  --secret <key>                         HMAC key for deterministic shifts & vault signing
  --vault <path>                         TokenVault JSON path (for clean reuse / reidentify)
  --vault-out <path>                     Write generated TokenVault JSON to disk
  -o, --output <path>                    Write cleaned output or scan report to file
  --write                                Update file in-place (clean) with .phiguard.bak backup
  --staged                               Scan only git staged files (for pre-commit hooks)
  --dry-run                              Preview guard changes without writing files
  --no-git / --no-claude / --no-mcp      Selectively skip targets during 'guard install'
  --json                                 Output JSON report
  --sarif                                Output SARIF 2.1.0 JSON
  --markdown                             Output GitHub-Flavored Markdown report
  --junit                                Output JUnit XML report
  --badge                                Output Shields.io PHI compliance badge Markdown
  --summary-only                         Omit finding rows in Markdown output
  --fail-on <critical|high|medium|low>   Exit 1 if any finding reaches threshold
  --min-score <0..100>                   Exit 1 if compliance score drops below threshold
  -v, --version                          Show version
  -h, --help                             Show help
`);
}

function collectFilesRecursive(target: string): string[] {
  const abs = path.resolve(target);
  if (!fs.existsSync(abs)) {
    throw new Error(`Path not found: ${target}`);
  }
  const stat = fs.statSync(abs);
  if (stat.isFile()) {
    return [abs];
  }
  const collected: string[] = [];
  const entries = fs.readdirSync(abs, { withFileTypes: true });
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(abs, entry.name);
    if (entry.isDirectory()) {
      collected.push(...collectFilesRecursive(full));
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (SCANNABLE_EXTS.has(ext) || entry.name.startsWith("XML")) {
        collected.push(full);
      }
    }
  }
  return collected;
}

interface ParsedCliArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseCliArgs(argv: string[]): ParsedCliArgs {
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg === "-o" || arg === "--output") {
      flags.output = argv[i + 1] ?? "";
      i += 1;
    } else if (arg.startsWith("--")) {
      const [rawKey, eqVal] = arg.slice(2).split("=", 2);
      const key = rawKey ?? "";
      if (eqVal !== undefined) {
        flags[key] = eqVal;
      } else if (
        [
          "profile",
          "mode",
          "format",
          "secret",
          "vault",
          "vault-out",
          "fail-on",
          "min-score",
          "output",
        ].includes(key)
      ) {
        flags[key] = argv[i + 1] ?? "";
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positionals.push(arg);
    }
  }

  const knownCommands = new Set([
    "scan",
    "clean",
    "clean-dir",
    "reidentify",
    "validate",
    "guard",
    "guard-check",
    "rules",
    "mcp",
  ]);
  const first = positionals[0] ?? "";
  if (knownCommands.has(first)) {
    return { command: first, positionals: positionals.slice(1), flags };
  }
  return { command: "scan", positionals, flags };
}

function collectStagedFiles(cwd: string): string[] {
  try {
    const out = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACMR"], {
      cwd,
      encoding: "utf-8",
    });
    return out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0)
      .map((rel) => path.resolve(cwd, rel))
      .filter((abs) => {
        if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) return false;
        const base = path.basename(abs);
        const ext = path.extname(base).toLowerCase();
        return SCANNABLE_EXTS.has(ext) || base.startsWith("XML");
      });
  } catch {
    return [];
  }
}

function writeOut(filePath: string, content: string): void {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, "utf-8");
}

function main(): void {
  const { command, positionals, flags } = parseCliArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(APP_VERSION);
    return;
  }
  if (flags.help) {
    printHelp();
    return;
  }

  const profile = ((flags.profile as string) || "all") as JurisdictionProfile;
  const mode = ((flags.mode as string) || "pseudonymize") as DeidentifyMode;
  const format = ((flags.format as string) || "auto") as InputFormat;
  const secret = typeof flags.secret === "string" ? flags.secret : undefined;
  const outputPath = typeof flags.output === "string" ? flags.output : undefined;

  if (command === "guard-check") {
    const rawStdin = fs.readFileSync(0, "utf-8");
    const extra = readToolTargetSnippet(rawStdin);
    const decision = evaluatePreToolUsePayload(rawStdin, profile, extra);
    if (flags.json) {
      console.log(JSON.stringify(decision, null, 2));
    } else if (decision.blocked) {
      console.error(decision.reason);
    }
    if (decision.blocked) {
      process.exit(2);
    }
    return;
  }

  if (command === "guard") {
    const sub = positionals[0] ?? "install";
    const cwd = process.cwd();
    if (sub === "status") {
      const status = getGuardStatus(cwd);
      if (flags.json) {
        console.log(JSON.stringify(status, null, 2));
      } else {
        console.log(`phiguard guard status (${status.cwd})`);
        console.log(`  git pre-commit hook : ${status.gitHookInstalled ? "installed" : "missing"}`);
        console.log(
          `  Claude PreToolUse   : ${status.claudeHookInstalled ? "installed" : "missing"}`,
        );
        console.log(`  .mcp.json server    : ${status.mcpConfigured ? "configured" : "missing"}`);
      }
      return;
    }

    const res = installGuards({
      cwd,
      profile,
      dryRun: Boolean(flags["dry-run"]),
      git: !flags["no-git"],
      claude: !flags["no-claude"],
      mcp: !flags["no-mcp"],
    });
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(
        res.dryRun ? "phiguard guard (dry-run preview):" : "phiguard guard hooks configured:",
      );
      console.log(
        `  git pre-commit hook : ${res.installedGitHook ? res.gitHookPath : "skipped (no .git or disabled)"}`,
      );
      console.log(
        `  Claude PreToolUse   : ${res.installedClaudeHook ? res.claudeSettingsPath : "skipped"}`,
      );
      console.log(
        `  .mcp.json server    : ${res.installedMcpConfig ? res.mcpConfigPath : "skipped"}`,
      );
    }
    return;
  }

  if (command === "mcp") {
    startMcpServer();
    return;
  }

  if (command === "rules") {
    const rules = listRules(profile);
    if (flags.json) {
      console.log(JSON.stringify({ profile, total: rules.length, rules }, null, 2));
      return;
    }
    console.log(`\nphiguard Rules (${profile}: ${rules.length})\n`);
    for (const r of rules) {
      console.log(`  [${r.severity.toUpperCase()}] ${r.id} — ${r.name} (${r.regulationRef})`);
    }
    console.log();
    return;
  }

  if (command === "validate") {
    const file = positionals[0];
    if (!file) {
      console.error("Usage: phiguard validate <fhir-file.json>");
      process.exit(1);
    }
    const content = fs.readFileSync(path.resolve(file), "utf-8");
    const report = validateFhirHipaa(content, profile === "all" ? "hipaa" : profile);
    console.log(JSON.stringify(report, null, 2));
    if (!report.hipaaCompliant || !report.validStructure) {
      process.exit(1);
    }
    return;
  }

  if (command === "reidentify") {
    const file = positionals[0];
    const vaultPath = typeof flags.vault === "string" ? flags.vault : undefined;
    if (!file || !vaultPath) {
      console.error(
        "Usage: phiguard reidentify <deidentified-file> --vault <vault.json> [--secret <key>]",
      );
      process.exit(1);
    }
    const content = fs.readFileSync(path.resolve(file), "utf-8");
    const vault = JSON.parse(fs.readFileSync(path.resolve(vaultPath), "utf-8")) as TokenVaultData;
    const restored = reidentify(content, vault, secret);
    if (outputPath) {
      writeOut(outputPath, restored);
    } else {
      process.stdout.write(restored);
    }
    return;
  }

  if (command === "clean-dir") {
    const inputDir = positionals[0];
    if (!inputDir) {
      console.error(
        "Usage: phiguard clean-dir <input-dir> [-o <output-dir>] [--profile all|hipaa|vn-byt|jp-appi] [--mode pseudonymize|redact|date-shift] [--vault <vault.json>] [--vault-out <vault.json>] [--json]",
      );
      process.exit(1);
    }
    const absIn = path.resolve(inputDir);
    const absOut = path.resolve(outputPath ?? `${absIn}-safe`);
    const filePaths = collectFilesRecursive(absIn);
    if (filePaths.length === 0) {
      console.error(`No scannable clinical files found in ${inputDir}`);
      process.exit(1);
    }

    let runningVault =
      typeof flags.vault === "string"
        ? (JSON.parse(fs.readFileSync(path.resolve(flags.vault), "utf-8")) as TokenVaultData)
        : undefined;
    let totalFindings = 0;
    let changedFiles = 0;
    const cleanedEntries: Array<{
      file: string;
      format: string;
      changed: boolean;
      findings: number;
      scoreBefore: number;
    }> = [];

    for (const absFile of filePaths) {
      const rel = path.relative(absIn, absFile) || path.basename(absFile);
      const raw = fs.readFileSync(absFile, "utf-8");
      const res = deidentify(raw, {
        profile,
        mode,
        format,
        secret,
        vault: runningVault,
      });
      runningVault = res.vault;
      totalFindings += res.findings.length;
      if (res.changed) changedFiles += 1;

      const outTarget = path.join(absOut, rel);
      writeOut(outTarget, res.output);
      cleanedEntries.push({
        file: rel,
        format: res.format,
        changed: res.changed,
        findings: res.findings.length,
        scoreBefore: res.summary.score,
      });
    }

    if (typeof flags["vault-out"] === "string" && runningVault) {
      writeOut(flags["vault-out"], `${JSON.stringify(runningVault, null, 2)}\n`);
    }

    if (flags.json) {
      console.log(
        JSON.stringify(
          {
            profile,
            mode,
            inputDir: absIn,
            outputDir: absOut,
            filesCleaned: cleanedEntries.length,
            changedFiles,
            totalFindings,
            files: cleanedEntries,
            vault: runningVault,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        `phiguard clean-dir: files=${cleanedEntries.length}, changed=${changedFiles}, findings=${totalFindings} -> ${absOut}`,
      );
    }
    return;
  }

  if (command === "clean") {
    const file = positionals[0];
    if (!file) {
      console.error(
        "Usage: phiguard clean <file> [--mode redact|pseudonymize|date-shift] [--write|-o <out>]",
      );
      process.exit(1);
    }
    const absFile = path.resolve(file);
    const content = fs.readFileSync(absFile, "utf-8");
    const seedVault =
      typeof flags.vault === "string"
        ? (JSON.parse(fs.readFileSync(path.resolve(flags.vault), "utf-8")) as TokenVaultData)
        : undefined;
    const result = deidentify(content, {
      profile,
      mode,
      format,
      secret,
      vault: seedVault,
    });

    if (typeof flags["vault-out"] === "string") {
      writeOut(flags["vault-out"], `${JSON.stringify(result.vault, null, 2)}\n`);
    }

    if (flags.write && result.changed) {
      fs.writeFileSync(`${absFile}.phiguard.bak`, content, "utf-8");
      fs.writeFileSync(absFile, result.output, "utf-8");
    }

    if (flags.json) {
      const payload = JSON.stringify(result, null, 2);
      if (outputPath) writeOut(outputPath, `${payload}\n`);
      else console.log(payload);
    } else if (outputPath) {
      writeOut(outputPath, result.output);
    } else if (!flags.write) {
      process.stdout.write(result.output);
    }
    return;
  }

  // Default: scan
  const cwd = process.cwd();
  const targets = positionals.length > 0 ? positionals : ["."];
  const filePaths = flags.staged ? collectStagedFiles(cwd) : targets.flatMap(collectFilesRecursive);
  const fileResults: FileScanResult[] = [];

  for (const abs of filePaths) {
    const raw = fs.readFileSync(abs, "utf-8");
    const res = scan(raw, { profile, format });
    fileResults.push({
      file: path.relative(cwd, abs) || path.basename(abs),
      summary: res.summary,
      findings: res.findings,
    });
  }

  const report = buildMultiFileReport(fileResults, profile);
  const asSarif = Boolean(flags.sarif);
  const asJson = Boolean(flags.json);
  const asMd = Boolean(flags.markdown);
  const asJunit = Boolean(flags.junit);
  const asBadge = Boolean(flags.badge);
  const summaryOnly = Boolean(flags["summary-only"]);

  let rendered: string;
  if (asSarif) {
    rendered = formatScanSarif(report, listRules(profile));
  } else if (asJson) {
    rendered = formatScanJson(report);
  } else if (asMd) {
    rendered = formatScanMarkdown(report, { summaryOnly });
  } else if (asJunit) {
    rendered = formatScanJunit(report);
  } else if (asBadge) {
    rendered = formatComplianceBadgeMarkdown(report.score, report.profile);
  } else {
    const header = `phiguard v${report.version} | Profile: ${report.profile} | Score: ${report.score}/100 (${report.grade}) | Findings: ${report.totalFindings}`;
    const rows = report.files.flatMap((fr) =>
      fr.findings.map(
        (f) =>
          `  [${f.severity.toUpperCase()}] ${fr.file}:${f.line} ${f.ruleId} (${f.maskedValue}) — ${f.regulationRef}`,
      ),
    );
    rendered = [header, ...rows, ""].join("\n");
  }

  if (outputPath) {
    writeOut(outputPath, rendered.endsWith("\n") ? rendered : `${rendered}\n`);
  } else {
    process.stdout.write(rendered.endsWith("\n") ? rendered : `${rendered}\n`);
  }

  const failOn = typeof flags["fail-on"] === "string" ? (flags["fail-on"] as Severity) : undefined;
  if (failOn && SEVERITY_ORDER[failOn]) {
    const minLevel = SEVERITY_ORDER[failOn];
    const breached = report.files.some((fr) =>
      fr.findings.some((f) => SEVERITY_ORDER[f.severity] >= minLevel),
    );
    if (breached) process.exit(1);
  }

  const minScoreRaw =
    typeof flags["min-score"] === "string" ? Number(flags["min-score"]) : undefined;
  if (minScoreRaw !== undefined && Number.isFinite(minScoreRaw) && report.score < minScoreRaw) {
    process.exit(1);
  }
}

main();
