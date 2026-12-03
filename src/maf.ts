import { deriveShiftDays, shiftCompactDate, shiftIsoDate } from "./date-shift.js";
import { getLineAndColumn, maskPhiValue, scanAndDeidentifyText } from "./detectors.js";
import type {
  DeidentifyMode,
  JurisdictionProfile,
  PhiCategory,
  PhiFinding,
  Severity,
} from "./types.js";
import type { TokenVault } from "./vault.js";

export interface MafProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface MafContext {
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

const REG_REF = "HIPAA §164.514(b) / NCI GDC-TCGA MAF Genomic Privacy Standard";

const SAMPLE_ID_COLS = new Set([
  "tumor_sample_barcode",
  "matched_norm_sample_barcode",
  "tumor_sample_uuid",
  "matched_norm_sample_uuid",
  "case_submitter_id",
  "submitter_id",
  "case_id",
  "patient_id",
  "subject_id",
  "bcr_patient_barcode",
]);

const NAME_COLS = new Set(["patient_name", "subject_name", "author", "collector", "clinician"]);
const FACILITY_COLS = new Set(["center", "institution", "hospital", "sequencing_center"]);
const DATE_COLS = new Set([
  "diagnosis_date",
  "collection_date",
  "specimen_date",
  "date_of_diagnosis",
]);
const DOB_COLS = new Set(["dob", "birth_date", "birthdate", "date_of_birth"]);
const AGE_COLS = new Set(["age", "age_at_diagnosis", "patient_age"]);
const NOTE_COLS = new Set([
  "clinical_notes",
  "notes",
  "comments",
  "pathology_notes",
  "description",
]);

function isAlreadyMasked(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (/^90\+$/.test(trimmed)) return true;
  if (/^(?:1900-01-01|19000101)$/.test(trimmed)) return true;
  return /^\[(?:REDACTED_[A-Z0-9_]+|[A-Z_]+_[A-Za-z0-9]+)\]$/.test(trimmed);
}

function addMafFinding(
  ctx: MafContext,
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
  const { line, column } = getLineAndColumn(ctx.source, offset);
  ctx.findings.push({
    ruleId: params.ruleId,
    ruleName: params.ruleName,
    category: params.category,
    severity: params.severity,
    regulationRef: REG_REF,
    line,
    column,
    start: offset,
    end: offset + clean.length,
    maskedValue: maskPhiValue(clean),
    replacement: params.replacement,
    ...(params.fieldPath ? { fieldPath: params.fieldPath } : {}),
  });
}

function tokenizeField(
  ctx: MafContext,
  category: PhiCategory,
  value: string,
  offset: number,
  ruleId: string,
  ruleName: string,
  severity: Severity,
  fieldPath: string,
): string {
  const clean = value.trim();
  if (!clean || isAlreadyMasked(clean) || /^(?:NA|\.|Unknown|NULL)$/i.test(clean)) {
    return value;
  }
  const replacement = ctx.vault.getToken(category, clean, ctx.mode);
  addMafFinding(ctx, offset, {
    ruleId,
    ruleName,
    category,
    severity,
    value: clean,
    replacement,
    fieldPath,
  });
  return replacement;
}

export function isMafText(input: string): boolean {
  const lines = input.split(/\r?\n/).slice(0, 25);
  let hasVersionComment = false;
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("#version")) {
      hasVersionComment = true;
      continue;
    }
    if (trimmed.startsWith("#")) continue;
    const cols = trimmed.split("\t");
    const colSet = new Set(cols.map((c) => c.trim()));
    if (
      colSet.has("Hugo_Symbol") &&
      (colSet.has("Tumor_Sample_Barcode") ||
        colSet.has("Matched_Norm_Sample_Barcode") ||
        colSet.has("Variant_Classification"))
    ) {
      return true;
    }
    if (hasVersionComment && colSet.has("Hugo_Symbol")) {
      return true;
    }
    break;
  }
  return false;
}

export function processMafText(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: MafProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const subjectId = options.subjectId ?? "maf-cohort";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectId);
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const ctx: MafContext = {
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

  const newline = input.includes("\r\n") ? "\r\n" : "\n";
  const rawLines = input.split(/\r?\n/);
  const outLines: string[] = [];

  let headerCols: string[] = [];
  let headerNorm: string[] = [];
  let foundHeader = false;
  let runningOffset = 0;

  const noteCells: Array<{
    rowOutIdx: number;
    colIdx: number;
    rawOffset: number;
    headerName: string;
  }> = [];

  for (let i = 0; i < rawLines.length; i++) {
    const rawLine = rawLines[i] ?? "";
    const lineOffset = runningOffset;
    runningOffset += rawLine.length + newline.length;

    const trimmed = rawLine.trim();
    if (!trimmed) {
      outLines.push(rawLine);
      continue;
    }

    if (trimmed.startsWith("#")) {
      const fileDateMatch = rawLine.match(/^(#filedate\s+)(\S+)(.*)$/i);
      if (fileDateMatch) {
        const prefix = fileDateMatch[1] ?? "#filedate ";
        const rawVal = fileDateMatch[2] ?? "";
        const rest = fileDateMatch[3] ?? "";
        if (!isAlreadyMasked(rawVal)) {
          let repl = vault.getToken("DATE", rawVal, mode);
          if (mode === "date-shift") {
            repl = /^\d{8}$/.test(rawVal)
              ? shiftCompactDate(rawVal, { shiftDays, referenceYear, capAgeOver89 }, false)
              : shiftIsoDate(rawVal, { shiftDays, referenceYear, capAgeOver89 }, false);
          }
          addMafFinding(ctx, lineOffset + prefix.length, {
            ruleId: "maf-header-date",
            ruleName: "MAF #filedate Header Metadata",
            category: "DATE",
            severity: "medium",
            value: rawVal,
            replacement: repl,
            fieldPath: "#filedate",
          });
          outLines.push(`${prefix}${repl}${rest}`);
        } else {
          outLines.push(rawLine);
        }
        continue;
      }

      if (/^#(?:version|reference|ncbi_build)/i.test(trimmed)) {
        outLines.push(rawLine);
        continue;
      }

      const commentScan = scanAndDeidentifyText(rawLine, {
        profile,
        mode,
        vault,
        shiftDays,
        referenceYear,
        capAgeOver89,
      });
      for (const f of commentScan.findings) {
        ctx.findings.push({
          ...f,
          ruleId: `maf-comment-${f.ruleId}`,
          ruleName: `${f.ruleName} (MAF Header Comment)`,
        });
      }
      outLines.push(commentScan.output);
      continue;
    }

    if (!foundHeader) {
      headerCols = rawLine.split("\t");
      headerNorm = headerCols.map((c) => c.trim().toLowerCase());
      foundHeader = true;
      outLines.push(rawLine);
      continue;
    }

    const cells = rawLine.split("\t");
    let cellOffset = lineOffset;

    for (let c = 0; c < cells.length; c++) {
      const val = cells[c] ?? "";
      const colName = headerNorm[c] ?? "";
      const rawHeader = headerCols[c] ?? colName;

      if (SAMPLE_ID_COLS.has(colName)) {
        if (val.trim().length >= 3 && !isAlreadyMasked(val)) {
          ctx.sensitiveTokens.add(val.trim());
        }
        cells[c] = tokenizeField(
          ctx,
          "MRN",
          val,
          cellOffset,
          "maf-sample-barcode",
          `MAF Subject/Sample Identifier (${rawHeader})`,
          "critical",
          rawHeader,
        );
      } else if (NAME_COLS.has(colName)) {
        for (const tok of val.trim().split(/[\s,^;]+/)) {
          if (tok.length >= 3 && !isAlreadyMasked(tok)) {
            ctx.sensitiveTokens.add(tok);
          }
        }
        cells[c] = tokenizeField(
          ctx,
          "PATIENT_NAME",
          val,
          cellOffset,
          "maf-subject-name",
          `MAF Subject/Investigator Name (${rawHeader})`,
          "critical",
          rawHeader,
        );
      } else if (FACILITY_COLS.has(colName)) {
        cells[c] = tokenizeField(
          ctx,
          "FACILITY_NAME",
          val,
          cellOffset,
          "maf-center-facility",
          `MAF Sequencing Center / Institution (${rawHeader})`,
          "medium",
          rawHeader,
        );
      } else if (DOB_COLS.has(colName) || DATE_COLS.has(colName)) {
        const clean = val.trim();
        if (clean && !isAlreadyMasked(clean) && !/^(?:NA|\.|Unknown)$/i.test(clean)) {
          const isBirth = DOB_COLS.has(colName);
          let repl = vault.getToken(isBirth ? "DOB" : "DATE", clean, mode);
          if (mode === "date-shift") {
            repl = /^\d{8}$/.test(clean)
              ? shiftCompactDate(clean, { shiftDays, referenceYear, capAgeOver89 }, isBirth)
              : shiftIsoDate(clean, { shiftDays, referenceYear, capAgeOver89 }, isBirth);
            if (isBirth && capAgeOver89) {
              const yMatch = clean.match(/^(\d{4})/);
              if (yMatch && referenceYear - Number.parseInt(yMatch[1] ?? "0", 10) > 89) {
                repl = "1900-01-01";
              }
            }
          }
          addMafFinding(ctx, cellOffset, {
            ruleId: isBirth ? "maf-dob" : "maf-clinical-date",
            ruleName: isBirth
              ? `MAF Birth Date (${rawHeader})`
              : `MAF Clinical Date (${rawHeader})`,
            category: isBirth ? "DOB" : "DATE",
            severity: isBirth ? "critical" : "medium",
            value: clean,
            replacement: repl,
            fieldPath: rawHeader,
          });
          cells[c] = repl;
        }
      } else if (AGE_COLS.has(colName)) {
        const clean = val.trim();
        const ageNum = Number.parseFloat(clean);
        if (capAgeOver89 && Number.isFinite(ageNum) && ageNum > 89 && !isAlreadyMasked(clean)) {
          const repl = mode === "redact" ? "[REDACTED_AGE_OVER_89]" : "90+";
          addMafFinding(ctx, cellOffset, {
            ruleId: "maf-age-over-89",
            ruleName: `MAF Age > 89 Safe Harbor Cap (${rawHeader})`,
            category: "DOB",
            severity: "critical",
            value: clean,
            replacement: repl,
            fieldPath: rawHeader,
          });
          cells[c] = repl;
        }
      } else if (NOTE_COLS.has(colName)) {
        noteCells.push({
          rowOutIdx: outLines.length,
          colIdx: c,
          rawOffset: cellOffset,
          headerName: rawHeader,
        });
      }

      cellOffset += val.length + 1;
    }

    outLines.push(cells.join("\t"));
  }

  // Pass 2: scrub narrative clinical note cells with inline detectors & cross-field tokens
  const sortedTokens = [...ctx.sensitiveTokens].sort((a, b) => b.length - a.length);
  for (const nc of noteCells) {
    const rowCells = (outLines[nc.rowOutIdx] ?? "").split("\t");
    const rawNote = rowCells[nc.colIdx] ?? "";
    if (!rawNote.trim() || isAlreadyMasked(rawNote)) continue;

    const noteScan = scanAndDeidentifyText(
      rawNote,
      { profile, mode, vault, shiftDays, referenceYear, capAgeOver89 },
      nc.headerName,
    );
    let updated = noteScan.output;
    for (const f of noteScan.findings) {
      ctx.findings.push({
        ...f,
        ruleId: `maf-note-${f.ruleId}`,
        ruleName: `${f.ruleName} (MAF ${nc.headerName})`,
      });
    }

    for (const tok of sortedTokens) {
      const escaped = tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const re = new RegExp(`(?<![A-Za-z0-9])${escaped}(?![A-Za-z0-9])`, "gi");
      if (re.test(updated)) {
        const mask = vault.getToken("MRN", tok, mode);
        updated = updated.replace(re, mask);
        addMafFinding(ctx, nc.rawOffset, {
          ruleId: "maf-cross-field-propagation",
          ruleName: `MAF Cross-Field PII Propagation (${nc.headerName})`,
          category: "MRN",
          severity: "high",
          value: tok,
          replacement: mask,
          fieldPath: nc.headerName,
        });
      }
    }
    rowCells[nc.colIdx] = updated;
    outLines[nc.rowOutIdx] = rowCells.join("\t");
  }

  return {
    output: outLines.join(newline),
    findings: ctx.findings,
  };
}

export const SAMPLE_MAF = [
  "#version 2.4",
  "#filedate 20250314",
  "#curator Dr. Marcus Bell <marcus.bell@oncology-center.org>",
  [
    "Hugo_Symbol",
    "Entrez_Gene_Id",
    "Center",
    "NCBI_Build",
    "Chromosome",
    "Start_Position",
    "End_Position",
    "Strand",
    "Variant_Classification",
    "Reference_Allele",
    "Tumor_Seq_Allele1",
    "Tumor_Seq_Allele2",
    "dbSNP_RS",
    "Tumor_Sample_Barcode",
    "Matched_Norm_Sample_Barcode",
    "Case_Submitter_ID",
    "Patient_Name",
    "Birth_Date",
    "Age_at_Diagnosis",
    "Diagnosis_Date",
    "Clinical_Notes",
  ].join("\t"),
  [
    "TP53",
    "7157",
    "Nordic Cancer Genomics Institute",
    "GRCh38",
    "chr17",
    "7674220",
    "7674220",
    "+",
    "Missense_Mutation",
    "C",
    "C",
    "T",
    "rs28934576",
    "TCGA-AB-2805-01A-01D-0739-09",
    "TCGA-AB-2805-11A-01D-0739-09",
    "SUB-VANCE-1934",
    "Elena Vance",
    "1934-05-12",
    "91",
    "2025-02-18",
    "Sample TCGA-AB-2805-01A-01D-0739-09 collected for Elena Vance (ID SUB-VANCE-1934), contact 617-555-0194.",
  ].join("\t"),
  [
    "EGFR",
    "1956",
    "Nordic Cancer Genomics Institute",
    "GRCh38",
    "chr7",
    "55191822",
    "55191822",
    "+",
    "Missense_Mutation",
    "T",
    "T",
    "G",
    "rs121434568",
    "TCGA-AB-2805-01A-01D-0739-09",
    "TCGA-AB-2805-11A-01D-0739-09",
    "SUB-VANCE-1934",
    "Elena Vance",
    "1934-05-12",
    "91",
    "2025-02-18",
    "Follow-up EGFR L858R re-biopsy confirmed for Vance.",
  ].join("\t"),
].join("\n");
