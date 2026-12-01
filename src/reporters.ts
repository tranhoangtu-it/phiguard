import type { MultiFileScanReport, PhiRule } from "./types.js";

function escapeMdCell(value: string): string {
  return value.replaceAll("|", "\\|").replaceAll("\r", "").replaceAll("\n", " ");
}

function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function sarifLevel(severity: string): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function formatScanJson(report: MultiFileScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatScanSarif(report: MultiFileScanReport, rules: readonly PhiRule[]): string {
  const sarifRules = rules.map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: `${r.name} (${r.regulationRef})` },
    fullDescription: { text: r.description },
    defaultConfiguration: { level: sarifLevel(r.severity) },
  }));

  const results: Array<Record<string, unknown>> = [];
  for (const fileRes of report.files) {
    for (const f of fileRes.findings) {
      results.push({
        ruleId: f.ruleId,
        level: sarifLevel(f.severity),
        message: {
          text: `${f.ruleName} detected (${f.maskedValue}) — ${f.regulationRef}${f.fieldPath ? ` at ${f.fieldPath}` : ""}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: fileRes.file },
              region: {
                startLine: Math.max(1, f.line),
                startColumn: Math.max(1, f.column),
              },
            },
          },
        ],
      });
    }
  }

  return JSON.stringify(
    {
      $schema:
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "phiguard",
              version: report.version,
              informationUri: "https://github.com/tranhoangtu-it/phiguard",
              rules: sarifRules,
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}

export function formatScanMarkdown(
  report: MultiFileScanReport,
  options: { summaryOnly?: boolean } = {},
): string {
  const lines: string[] = [
    "## phiguard Clinical Compliance & PHI Scan Report",
    "",
    `- **Profile:** \`${escapeMdCell(report.profile)}\``,
    `- **Compliance Score:** \`${report.score}/100\` (\`${report.grade}\`)`,
    `- **Files Scanned:** \`${report.filesScanned}\``,
    `- **Total PHI Findings:** \`${report.totalFindings}\` (critical: \`${report.bySeverity.critical}\`, high: \`${report.bySeverity.high}\`, medium: \`${report.bySeverity.medium}\`, low: \`${report.bySeverity.low}\`)`,
    "",
  ];

  if (options.summaryOnly) {
    return `${lines.join("\n")}\n`;
  }

  if (report.totalFindings === 0) {
    lines.push("_No unredacted PHI findings detected under the selected profile._", "");
    return `${lines.join("\n")}\n`;
  }

  lines.push(
    "| File | Format | Severity | Rule | Masked Preview | Regulation | Location |",
    "|---|---|---|---|---|---|---|",
  );
  for (const fileRes of report.files) {
    for (const f of fileRes.findings) {
      const loc = f.fieldPath ? `line ${f.line} (${f.fieldPath})` : `line ${f.line}:${f.column}`;
      lines.push(
        `| \`${escapeMdCell(fileRes.file)}\` | \`${fileRes.summary.format}\` | \`${f.severity}\` | \`${escapeMdCell(f.ruleId)}\` | \`${escapeMdCell(f.maskedValue)}\` | ${escapeMdCell(f.regulationRef)} | ${escapeMdCell(loc)} |`,
      );
    }
  }
  lines.push("");
  return `${lines.join("\n")}\n`;
}

export function formatScanJunit(report: MultiFileScanReport): string {
  const cases: string[] = [];
  for (const fileRes of report.files) {
    if (fileRes.findings.length === 0) {
      cases.push(
        `    <testcase classname="phiguard.${escapeXml(fileRes.summary.format)}" name="${escapeXml(fileRes.file)}" />`,
      );
      continue;
    }
    const details = fileRes.findings
      .map(
        (f) =>
          `[${f.severity.toUpperCase()}] ${f.ruleId} (${f.maskedValue}) at line ${f.line}${f.fieldPath ? ` (${f.fieldPath})` : ""} — ${f.regulationRef}`,
      )
      .join("\n");
    cases.push(
      `    <testcase classname="phiguard.${escapeXml(fileRes.summary.format)}" name="${escapeXml(fileRes.file)}">\n      <failure message="${escapeXml(`${fileRes.findings.length} PHI finding(s)`)}" type="PhiLeakage">${escapeXml(details)}</failure>\n    </testcase>`,
    );
  }

  const failures = report.files.filter((f) => f.findings.length > 0).length;
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuite name="phiguard" tests="${report.filesScanned}" failures="${failures}" timestamp="${escapeXml(report.scannedAt)}">`,
    "  <properties>",
    `    <property name="phiguard.version" value="${escapeXml(report.version)}" />`,
    `    <property name="phiguard.profile" value="${escapeXml(report.profile)}" />`,
    `    <property name="phiguard.score" value="${report.score}" />`,
    "  </properties>",
    ...cases,
    "</testsuite>",
    "",
  ].join("\n");
}

export function formatComplianceBadgeUrl(score: number, profile: string): string {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const color =
    clamped >= 95 ? "10B981" : clamped >= 80 ? "38BDF8" : clamped >= 60 ? "F59E0B" : "EF4444";
  const safeProfile = encodeURIComponent(profile.replaceAll("-", "_").replaceAll(" ", "_"));
  return `https://img.shields.io/badge/PHI_Safe-${clamped}%2F100_${safeProfile}-${color}`;
}

export function formatComplianceBadgeMarkdown(score: number, profile: string): string {
  const url = formatComplianceBadgeUrl(score, profile);
  return `[![PHI Compliance](${url})](https://github.com/tranhoangtu-it/phiguard)`;
}
