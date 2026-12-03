import { deriveShiftDays, shiftIsoDate } from "./date-shift.js";
import { getLineAndColumn, maskPhiValue, scanAndDeidentifyText } from "./detectors.js";
import type {
  DeidentifyMode,
  JurisdictionProfile,
  PhiCategory,
  PhiFinding,
  Severity,
} from "./types.js";
import type { TokenVault } from "./vault.js";

export interface SdrfProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface SdrfContext {
  source: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  vault: TokenVault;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  findings: PhiFinding[];
  sensitiveTokens: Set<string>;
}

const REG_REF = "HIPAA §164.514(b) / EMBL-EBI MAGE-TAB SDRF-Proteomics De-identification Standard";

function isAlreadyMasked(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || /^not available$|^not applicable$|^anonymized$/i.test(trimmed)) return true;
  if (/^90\+$/.test(trimmed)) return true;
  if (/^(?:1900-01-01|19000101|1900)$/.test(trimmed)) return true;
  return /^\[(?:REDACTED(?:_[A-Z0-9_]+)?|[A-Z_]+_[A-Za-z0-9]+)\]$/.test(trimmed);
}

function addSdrfFinding(
  ctx: SdrfContext,
  offset: number,
  params: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    value: string;
    replacement: string;
    fieldPath?: string;
  },
): void {
  const clean = params.value.trim();
  if (!clean) return;
  const { line, column } = getLineAndColumn(ctx.source, Math.max(0, offset));
  ctx.findings.push({
    ruleId: params.ruleId,
    ruleName: params.ruleName,
    category: params.category,
    severity: params.severity,
    regulationRef: REG_REF,
    line,
    column,
    start: Math.max(0, offset),
    end: Math.max(0, offset) + clean.length,
    maskedValue: maskPhiValue(clean),
    replacement: params.replacement,
    ...(params.fieldPath ? { fieldPath: params.fieldPath } : {}),
  });
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function recordSensitiveToken(ctx: SdrfContext, value: string, splitWords = true): void {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length < 3 || isAlreadyMasked(trimmed)) return;
  ctx.sensitiveTokens.add(trimmed);
  if (!splitWords) return;
  for (const part of trimmed.split(/[\s,;()]+/)) {
    const clean = part.trim();
    if (
      clean.length >= 4 &&
      /[A-Za-z]/.test(clean) &&
      !/^(?:dr|mr|ms|mrs|prof|clinic|center|hospital|institute|general|proteomics)$/i.test(clean)
    ) {
      ctx.sensitiveTokens.add(clean);
    }
  }
}

function normalizeSdrfHeader(col: string): string {
  return col.trim().toLowerCase();
}

function classifySdrfColumn(normHeader: string): {
  kind:
    | "keep"
    | "age"
    | "dob"
    | "date"
    | "patient-id"
    | "patient-name"
    | "practitioner"
    | "email"
    | "phone"
    | "facility"
    | "file-path"
    | "free-text";
} {
  if (
    normHeader === "source name" ||
    normHeader === "assay name" ||
    normHeader === "technology type" ||
    normHeader.includes("[organism]") ||
    normHeader.includes("[organism part]") ||
    normHeader.includes("[disease]") ||
    normHeader.includes("[cell type]") ||
    normHeader.includes("[biological replicate]") ||
    normHeader.includes("[instrument]") ||
    normHeader.includes("[modification parameters]") ||
    normHeader.includes("[precursor mass tolerance]") ||
    normHeader.includes("[fragment mass tolerance]") ||
    normHeader.includes("[proteomics data acquisition method]") ||
    normHeader.includes("[cleavage agent details]") ||
    normHeader.includes("[fraction identifier]")
  ) {
    return { kind: "keep" };
  }
  if (normHeader.includes("[age")) return { kind: "age" };
  if (normHeader.includes("birth") || normHeader.includes("[dob")) return { kind: "dob" };
  if (normHeader.includes("date")) return { kind: "date" };
  if (
    normHeader.includes("patient name") ||
    normHeader.includes("subject name") ||
    normHeader.includes("person name")
  ) {
    return { kind: "patient-name" };
  }
  if (
    normHeader.includes("patient id") ||
    normHeader.includes("subject id") ||
    normHeader.includes("[mrn") ||
    normHeader.includes("individual")
  ) {
    return { kind: "patient-id" };
  }
  if (
    normHeader.includes("submitter name") ||
    normHeader.includes("investigator") ||
    normHeader.includes("operator") ||
    normHeader.includes("clinician") ||
    normHeader.includes("physician")
  ) {
    return { kind: "practitioner" };
  }
  if (normHeader.includes("email")) return { kind: "email" };
  if (normHeader.includes("phone") || normHeader.includes("tel")) return { kind: "phone" };
  if (
    normHeader.includes("hospital") ||
    normHeader.includes("institution") ||
    normHeader.includes("facility") ||
    normHeader.includes("clinic")
  ) {
    return { kind: "facility" };
  }
  if (normHeader.includes("data file") || normHeader.includes("file uri")) {
    return { kind: "file-path" };
  }
  if (
    normHeader.includes("[note") ||
    normHeader.includes("[description") ||
    normHeader.includes("[comment]")
  ) {
    return { kind: "free-text" };
  }
  return { kind: "keep" };
}

function scrubFreeTextCell(
  ctx: SdrfContext,
  text: string,
  offset: number,
  fieldPath: string,
): string {
  const scanned = scanAndDeidentifyText(text, {
    profile: ctx.profile,
    mode: ctx.mode,
    vault: ctx.vault,
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  });
  let updated = scanned.output;
  for (const f of scanned.findings) {
    addSdrfFinding(ctx, offset + f.start, {
      ruleId: `sdrf-${f.ruleId}`,
      ruleName: `SDRF ${f.ruleName}`,
      category: f.category,
      severity: f.severity,
      value: text.slice(f.start, f.end),
      replacement: f.replacement ?? "[REDACTED]",
      fieldPath,
    });
  }
  const sorted = [...ctx.sensitiveTokens]
    .filter((tok) => tok.length >= 3 && !isAlreadyMasked(tok))
    .sort((a, b) => b.length - a.length);
  for (const tok of sorted) {
    const re = new RegExp(`(?<![A-Za-z0-9_-])${escapeRegExp(tok)}(?![A-Za-z0-9_-])`, "gi");
    updated = updated.replace(re, (matched, matchOffset: number) => {
      if (isAlreadyMasked(matched)) return matched;
      const rep = ctx.vault.getToken("PATIENT_NAME", matched, ctx.mode);
      addSdrfFinding(ctx, offset + matchOffset, {
        ruleId: "sdrf-cross-field-leak",
        ruleName: "SDRF Cross-Field PII Propagation",
        category: "PATIENT_NAME",
        severity: "high",
        value: matched,
        replacement: rep,
        fieldPath,
      });
      return rep;
    });
  }
  return updated;
}

/**
 * Detects whether text is a MAGE-TAB SDRF-Proteomics metadata TSV table.
 */
export function isSdrfText(text: string): boolean {
  const firstLine = (text.trimStart().split(/\r?\n/)[0] ?? "").toLowerCase();
  if (!firstLine.includes("\t")) return false;
  const cols = firstLine.split("\t").map((c) => c.trim());
  const hasSourceName = cols.some((c) => c === "source name" || c === "assay name");
  const hasSdrfBracket = cols.some((c) =>
    /^(?:characteristics|comment|factor value)\[[^\]]+\]$/.test(c),
  );
  return hasSourceName && hasSdrfBracket;
}

/**
 * De-identifies MAGE-TAB SDRF-Proteomics TSV metadata tables while preserving ontology annotations and MS acquisition parameters.
 */
export function processSdrfText(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string | undefined,
  vault: TokenVault,
  options: SdrfProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const subjectId = options.subjectId ?? "sdrf-subject";
  const shiftDays =
    options.shiftDays ?? deriveShiftDays(secret ?? "phiguard-default-secret", subjectId);

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const lines = input.split(/\r?\n/);
  if (lines.length < 2) {
    return { output: input, findings: [] };
  }

  const headerLine = lines[0] ?? "";
  const headers = headerLine.split("\t").map(normalizeSdrfHeader);

  const ctx: SdrfContext = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays,
    referenceYear,
    capAgeOver89,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  // Pass 1: Harvest sensitive PII/PHI values for cross-field free-text scrubbing.
  for (let rowIdx = 1; rowIdx < lines.length; rowIdx++) {
    const row = lines[rowIdx] ?? "";
    if (!row.trim()) continue;
    const cells = row.split("\t");
    for (let cIdx = 0; cIdx < Math.min(cells.length, headers.length); cIdx++) {
      const col = headers[cIdx] ?? "";
      const cls = classifySdrfColumn(col);
      const cell = (cells[cIdx] ?? "").trim();
      if (!cell || isAlreadyMasked(cell)) continue;
      if (
        cls.kind === "patient-name" ||
        cls.kind === "patient-id" ||
        cls.kind === "practitioner" ||
        cls.kind === "email"
      ) {
        recordSensitiveToken(ctx, cell, cls.kind === "patient-name" || cls.kind === "practitioner");
      }
    }
  }

  const outLines: string[] = [headerLine];
  let runningOffset = headerLine.length + 1;

  for (let rowIdx = 1; rowIdx < lines.length; rowIdx++) {
    const row = lines[rowIdx] ?? "";
    if (!row.trim()) {
      outLines.push(row);
      runningOffset += row.length + 1;
      continue;
    }

    const cells = row.split("\t");
    let cellOffset = runningOffset;
    const outCells = cells.map((rawCell, cIdx) => {
      const col = headers[cIdx] ?? `col_${cIdx}`;
      const cls = classifySdrfColumn(col);
      const trimmed = rawCell.trim();
      let updated = rawCell;

      if (trimmed && !isAlreadyMasked(trimmed) && cls.kind !== "keep") {
        if (cls.kind === "age") {
          const ageMatch = trimmed.match(/(\d{1,3})/);
          const ageVal = ageMatch ? Number(ageMatch[1]) : Number.NaN;
          if (Number.isFinite(ageVal) && ageVal > 89 && ctx.capAgeOver89) {
            const rep = trimmed.replace(String(ageVal), "90+");
            addSdrfFinding(ctx, cellOffset, {
              ruleId: "sdrf-age-over-89",
              ruleName: "HIPAA Safe Harbor Age > 89 Cap",
              category: "DOB",
              severity: "high",
              value: trimmed,
              replacement: rep,
              fieldPath: col,
            });
            updated = rawCell.replace(trimmed, rep);
          }
        } else if (cls.kind === "dob" || cls.kind === "date") {
          const isDob = cls.kind === "dob";
          const shiftCfg = {
            shiftDays: ctx.shiftDays,
            referenceYear: ctx.referenceYear,
            capAgeOver89: ctx.capAgeOver89,
          };
          const iso = trimmed.match(/^(\d{4})-(\d{2})-(\d{2})/);
          let rep: string;
          if (iso && ctx.mode === "date-shift") {
            rep = shiftIsoDate(iso[0], shiftCfg, isDob);
          } else if (isDob) {
            rep = "1900-01-01";
          } else {
            rep = ctx.vault.getToken("DATE", trimmed, ctx.mode);
          }
          addSdrfFinding(ctx, cellOffset, {
            ruleId: isDob ? "sdrf-birth-date" : "sdrf-acquisition-date",
            ruleName: isDob ? "SDRF Birth Date" : "SDRF Acquisition Date",
            category: isDob ? "DOB" : "DATE",
            severity: isDob ? "critical" : "high",
            value: trimmed,
            replacement: rep,
            fieldPath: col,
          });
          updated = rawCell.replace(trimmed, rep);
        } else if (cls.kind === "file-path") {
          const hasPathPii = /(?:\/Users\/|\/home\/|C:\\Users\\)/i.test(trimmed);
          if (hasPathPii) {
            const base = trimmed.split(/[\\/]/).pop() || "sample.raw";
            const rep = `/redacted/${base}`;
            addSdrfFinding(ctx, cellOffset, {
              ruleId: "sdrf-local-file-path",
              ruleName: "SDRF Local User Path Leak",
              category: "ADDRESS",
              severity: "medium",
              value: trimmed,
              replacement: rep,
              fieldPath: col,
            });
            updated = rawCell.replace(trimmed, rep);
          }
        } else if (cls.kind === "free-text") {
          updated = scrubFreeTextCell(ctx, rawCell, cellOffset, col);
        } else {
          const cat: PhiCategory =
            cls.kind === "patient-id"
              ? "MRN"
              : cls.kind === "patient-name"
                ? "PATIENT_NAME"
                : cls.kind === "practitioner"
                  ? "PRACTITIONER_NAME"
                  : cls.kind === "email"
                    ? "EMAIL"
                    : cls.kind === "phone"
                      ? "PHONE"
                      : "FACILITY_NAME";
          const sev: Severity =
            cls.kind === "patient-id" || cls.kind === "patient-name" ? "critical" : "high";
          const rep = ctx.vault.getToken(cat, trimmed, ctx.mode);
          addSdrfFinding(ctx, cellOffset, {
            ruleId: `sdrf-${cls.kind}`,
            ruleName: `SDRF ${col}`,
            category: cat,
            severity: sev,
            value: trimmed,
            replacement: rep,
            fieldPath: col,
          });
          updated = rawCell.replace(trimmed, rep);
        }
      }

      cellOffset += rawCell.length + 1;
      return updated;
    });

    outLines.push(outCells.join("\t"));
    runningOffset += row.length + 1;
  }

  return { output: outLines.join("\n"), findings: ctx.findings };
}

export const SAMPLE_SDRF_TSV = [
  [
    "source name",
    "characteristics[organism]",
    "characteristics[organism part]",
    "characteristics[disease]",
    "characteristics[patient name]",
    "characteristics[patient id]",
    "characteristics[birth date]",
    "characteristics[age]",
    "assay name",
    "comment[instrument]",
    "comment[submitter name]",
    "comment[submitter email]",
    "comment[institution]",
    "comment[collection date]",
    "comment[data file]",
    "comment[notes]",
  ].join("\t"),
  [
    "SUBJ-01",
    "Homo sapiens",
    "hippocampus",
    "Alzheimer disease",
    "Vance, Elena",
    "MRN-884120",
    "1932-05-14",
    "94Y",
    "run_01",
    "Orbitrap Exploris 480",
    "Dr. Marcus Bell",
    "m.bell@nordichospital.org",
    "Nordic Brain Biobank",
    "2025-03-14",
    "C:\\Users\\mbell\\Desktop\\Vance_Elena_MRN884120.raw",
    "Elena Vance (MRN-884120) CSF digest acquired by Dr. Marcus Bell",
  ].join("\t"),
].join("\n");
