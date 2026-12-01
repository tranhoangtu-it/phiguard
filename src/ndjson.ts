import { processFhirJson } from "./fhir.js";
import type { DeidentifyMode, JurisdictionProfile, PhiFinding } from "./types.js";
import type { TokenVault } from "./vault.js";

interface NdjsonLineItem {
  lineNo: number;
  resourceType: string;
  obj: Record<string, unknown>;
}

/**
 * Checks whether input contains two or more newline-delimited HL7 FHIR JSON resources (`.ndjson`).
 */
export function isFhirNdjson(content: string): boolean {
  const lines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length < 2) {
    return false;
  }
  for (const line of lines) {
    if (!line.startsWith("{")) {
      return false;
    }
    try {
      const parsed = JSON.parse(line) as { resourceType?: unknown } | null;
      if (!parsed || typeof parsed !== "object" || typeof parsed.resourceType !== "string") {
        return false;
      }
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * De-identifies HL7 FHIR Bulk Data `$export` NDJSON while preserving cross-line Reference consistency.
 */
export function processFhirNdjson(
  ndjsonText: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: {
    subjectId?: string;
    shiftDays?: number;
    referenceYear?: number;
    capAgeOver89?: boolean;
  },
): { output: string; findings: PhiFinding[] } {
  const rawLines = ndjsonText.split(/\r?\n/);
  const items: NdjsonLineItem[] = [];

  for (let i = 0; i < rawLines.length; i++) {
    const trimmed = rawLines[i]?.trim() ?? "";
    if (!trimmed) continue;
    const parsed = JSON.parse(trimmed) as { resourceType?: unknown } | null;
    if (!parsed || typeof parsed !== "object" || typeof parsed.resourceType !== "string") {
      throw new Error(`Invalid FHIR NDJSON resource on line ${i + 1}`);
    }
    items.push({
      lineNo: i + 1,
      resourceType: parsed.resourceType,
      obj: parsed as Record<string, unknown>,
    });
  }

  if (items.length === 0) {
    return { output: ndjsonText, findings: [] };
  }

  const syntheticBundle = {
    resourceType: "Bundle",
    type: "collection",
    entry: items.map((item) => ({ resource: item.obj })),
  };

  const bundleRes = processFhirJson(
    JSON.stringify(syntheticBundle),
    profile,
    mode,
    secret,
    vault,
    options,
  );
  const transformedBundle = JSON.parse(bundleRes.output) as {
    entry?: Array<{ resource?: Record<string, unknown> }>;
  };

  const outLines = items.map((item, idx) => {
    const resObj = transformedBundle.entry?.[idx]?.resource ?? item.obj;
    return JSON.stringify(resObj);
  });

  const remappedFindings = bundleRes.findings.map((finding) => {
    const match = finding.fieldPath?.match(/^Bundle\.entry\[(\d+)\]\.resource(.*)$/);
    if (!match?.[1]) {
      return finding;
    }
    const idx = Number(match[1]);
    const item = items[idx];
    if (!item) {
      return finding;
    }
    const suffix = match[2] ?? "";
    return {
      ...finding,
      line: item.lineNo,
      fieldPath: `ndjson[${item.lineNo}].${item.resourceType}${suffix}`,
    };
  });

  const output = ndjsonText.endsWith("\n") ? `${outLines.join("\n")}\n` : outLines.join("\n");
  return { output, findings: remappedFindings };
}
