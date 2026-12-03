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

export interface Gff3ProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface Gff3Context {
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

const REG_REF = "HIPAA §164.514(b) / Sequence Ontology GFF3 Clinical Genomics De-identification";

const SAFE_PLACEHOLDERS = [
  /^\[redacted(?:_[a-z0-9_]+)?\]$/i,
  /^90\+$/i,
  /^(?:1900-01-01|19000101)$/,
];

function isAlreadyMasked(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed) return true;
  return SAFE_PLACEHOLDERS.some((re) => re.test(trimmed));
}

function addGff3Finding(
  ctx: Gff3Context,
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

function recordSensitiveToken(ctx: Gff3Context, val: string, splitWords = true): void {
  const trimmed = val.trim();
  if (!trimmed || trimmed.length < 3 || isAlreadyMasked(trimmed)) return;
  ctx.sensitiveTokens.add(trimmed);
  if (!splitWords) return;
  for (const part of trimmed.split(/[\s,;()]+/)) {
    const clean = part.trim();
    if (
      clean.length >= 4 &&
      /[A-Za-z]/.test(clean) &&
      !/^(?:dr|mr|ms|mrs|prof|core|lab|clinic|center|hospital|institute|general|genomics)$/i.test(
        clean,
      )
    ) {
      ctx.sensitiveTokens.add(clean);
    }
  }
}

function maskDateValue(ctx: Gff3Context, raw: string, isDob: boolean): string {
  const shiftCfg = {
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  };
  const iso = raw.trim().match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (iso) {
    if (ctx.mode === "date-shift") return shiftIsoDate(iso[0], shiftCfg, isDob);
    return isDob ? "1900-01-01" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  const compact = raw.trim().match(/^(\d{4})(\d{2})(\d{2})$/);
  if (compact) {
    if (ctx.mode === "date-shift") return shiftCompactDate(compact[0], shiftCfg, isDob);
    return isDob ? "19000101" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  return ctx.vault.getToken("DATE", raw, ctx.mode);
}

function scrubLocalPath(val: string): string | null {
  if (!/(?:[A-Za-z]:\\(?:Users|Documents|Data|Clinics|Home)\\|^\/(?:Users|home)\/)/i.test(val)) {
    return null;
  }
  const parts = val.split(/[\\/]/).filter(Boolean);
  const basename = parts[parts.length - 1] ?? "sample.gff3";
  return `/redacted/${basename}`;
}

function propagateTokensInText(
  ctx: Gff3Context,
  text: string,
  offset: number,
  fieldPath: string,
): string {
  if (!text || ctx.sensitiveTokens.size === 0) return text;
  const ordered = Array.from(ctx.sensitiveTokens).sort((a, b) => b.length - a.length);
  let out = text;
  for (const tok of ordered) {
    const escaped = escapeRegExp(tok);
    const re = new RegExp(`(?<![A-Za-z0-9-])${escaped}(?![A-Za-z0-9-])`, "gi");
    out = out.replace(re, (match) => {
      if (isAlreadyMasked(match)) return match;
      const replacement = ctx.vault.getToken("PATIENT_NAME", match, ctx.mode);
      addGff3Finding(ctx, offset, {
        ruleId: "gff3-cross-field-leak",
        ruleName: "GFF3 Cross-Field PII Token Leak",
        category: "PATIENT_NAME",
        severity: "high",
        value: match,
        replacement,
        fieldPath,
      });
      return replacement;
    });
  }
  return out;
}

/**
 * Checks whether ASCII text is a Sequence Ontology GFF3 genomic annotation file.
 */
export function isGff3Text(text: string): boolean {
  const cleaned = text.replace(/^\uFEFF/, "").trimStart();
  return /^##gff-version\s+3(?:\.\d+)?\b/im.test(cleaned.slice(0, 1024));
}

/**
 * Scans and de-identifies GFF3 pragma headers and column-9 PHI attributes while preserving genomic coordinates, types & HGNC/Ensembl IDs.
 */
export function processGff3Text(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: Gff3ProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const ctx: Gff3Context = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays: options.shiftDays ?? deriveShiftDays(options.subjectId ?? "gff3-subject", secret),
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? true,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  const lines = input.split("\n");
  const outLines: string[] = [];
  let lineOffset = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const curOffset = lineOffset;
    lineOffset += line.length + 1;

    if (!line.trim()) {
      outLines.push(line);
      continue;
    }

    if (line.startsWith("#")) {
      if (
        /^##(?:gff-version|sequence-region|species|genome-build|###)/i.test(line) &&
        !/[A-Za-z]:\\Users\\|\bpatient\b|\bmrn\b/i.test(line)
      ) {
        outLines.push(line);
        continue;
      }

      const kvMatch = line.match(/^(#+\s*)([A-Za-z0-9_.-]+)(\s*[:=]\s*|\s+)(.+)$/);
      if (!kvMatch?.[2] || !kvMatch?.[4]) {
        const scanned = scanAndDeidentifyText(line, ctx, `header[${i + 1}]`);
        for (const f of scanned.findings) {
          addGff3Finding(ctx, curOffset + f.start, {
            ruleId: `gff3-${f.ruleId}`,
            ruleName: `GFF3 Header (${f.ruleName})`,
            category: f.category,
            severity: f.severity,
            value: line.slice(f.start, f.end),
            replacement: f.replacement ?? "[REDACTED]",
            fieldPath: `header[${i + 1}]`,
          });
        }
        outLines.push(scanned.output);
        continue;
      }

      const [, prefix, rawKey, sep, rawVal] = kvMatch;
      const key = rawKey.toLowerCase();
      let nextVal = rawVal;

      if (!isAlreadyMasked(rawVal)) {
        const scrubbedPath = scrubLocalPath(rawVal);
        if (scrubbedPath) {
          nextVal = propagateTokensInText(ctx, scrubbedPath, curOffset, `#${rawKey}`);
          addGff3Finding(ctx, curOffset, {
            ruleId: "gff3-local-file-path",
            ruleName: "GFF3 Workstation File Path",
            category: "ADDRESS",
            severity: "high",
            value: rawVal,
            replacement: nextVal,
            fieldPath: `#${rawKey}`,
          });
        } else if (/^(?:age|patient_?age|subject_?age)$/i.test(key) && ctx.capAgeOver89) {
          const age = Number.parseFloat(rawVal);
          if (Number.isFinite(age) && age > 89) {
            nextVal = "90+";
            addGff3Finding(ctx, curOffset, {
              ruleId: "gff3-age-over-89",
              ruleName: "GFF3 Subject Age > 89 (HIPAA Safe Harbor)",
              category: "DOB",
              severity: "critical",
              value: rawVal,
              replacement: nextVal,
              fieldPath: `#${rawKey}`,
            });
          }
        } else if (/^(?:dob|birth_?date|birthdate)$/i.test(key)) {
          nextVal = maskDateValue(ctx, rawVal, true);
          addGff3Finding(ctx, curOffset, {
            ruleId: "gff3-birth-date",
            ruleName: "GFF3 Patient Birth Date",
            category: "DOB",
            severity: "critical",
            value: rawVal,
            replacement: nextVal,
            fieldPath: `#${rawKey}`,
          });
        } else if (/(?:_date$|^study_date|^sample_date|^date$)/i.test(key)) {
          nextVal = maskDateValue(ctx, rawVal, false);
          addGff3Finding(ctx, curOffset, {
            ruleId: "gff3-sample-date",
            ruleName: "GFF3 Clinical Sample Date",
            category: "DATE",
            severity: "high",
            value: rawVal,
            replacement: nextVal,
            fieldPath: `#${rawKey}`,
          });
        } else if (/^(?:patient_?id|subject_?id|mrn)$/i.test(key)) {
          recordSensitiveToken(ctx, rawVal, false);
          nextVal = ctx.vault.getToken("MRN", rawVal, ctx.mode);
          addGff3Finding(ctx, curOffset, {
            ruleId: "gff3-patient-id",
            ruleName: "GFF3 Patient / Subject ID",
            category: "MRN",
            severity: "critical",
            value: rawVal,
            replacement: nextVal,
            fieldPath: `#${rawKey}`,
          });
        } else if (/^(?:patient_?name|subject_?name|patient)$/i.test(key)) {
          recordSensitiveToken(ctx, rawVal, true);
          nextVal = ctx.vault.getToken("PATIENT_NAME", rawVal, ctx.mode);
          addGff3Finding(ctx, curOffset, {
            ruleId: "gff3-patient-name",
            ruleName: "GFF3 Patient Name",
            category: "PATIENT_NAME",
            severity: "critical",
            value: rawVal,
            replacement: nextVal,
            fieldPath: `#${rawKey}`,
          });
        } else if (
          /^(?:contact|submitter|operator|clinician|physician|hospital|institution|facility)$/i.test(
            key,
          )
        ) {
          const isFacility = /^(?:hospital|institution|facility)$/i.test(key);
          const scanned = scanAndDeidentifyText(rawVal, ctx, `#${rawKey}`);
          if (scanned.findings.length > 0) {
            nextVal = scanned.output;
            for (const f of scanned.findings) {
              addGff3Finding(ctx, curOffset, {
                ruleId: `gff3-${f.ruleId}`,
                ruleName: `GFF3 ${rawKey} (${f.ruleName})`,
                category: f.category,
                severity: f.severity,
                value: rawVal.slice(f.start, f.end),
                replacement: f.replacement ?? "[REDACTED]",
                fieldPath: `#${rawKey}`,
              });
            }
          } else {
            recordSensitiveToken(ctx, rawVal, !isFacility);
            const cat: PhiCategory = isFacility ? "FACILITY_NAME" : "PRACTITIONER_NAME";
            nextVal = ctx.vault.getToken(cat, rawVal, ctx.mode);
            addGff3Finding(ctx, curOffset, {
              ruleId: isFacility ? "gff3-facility" : "gff3-contact-person",
              ruleName: `GFF3 ${rawKey}`,
              category: cat,
              severity: "high",
              value: rawVal,
              replacement: nextVal,
              fieldPath: `#${rawKey}`,
            });
          }
        } else {
          const scanned = scanAndDeidentifyText(rawVal, ctx, `#${rawKey}`);
          if (scanned.findings.length > 0) {
            nextVal = scanned.output;
            for (const f of scanned.findings) {
              addGff3Finding(ctx, curOffset, {
                ruleId: `gff3-${f.ruleId}`,
                ruleName: `GFF3 Header (${f.ruleName})`,
                category: f.category,
                severity: f.severity,
                value: rawVal.slice(f.start, f.end),
                replacement: f.replacement ?? "[REDACTED]",
                fieldPath: `#${rawKey}`,
              });
            }
          }
          nextVal = propagateTokensInText(ctx, nextVal, curOffset, `#${rawKey}`);
        }
      }

      outLines.push(`${prefix}${rawKey}${sep}${nextVal}`);
      continue;
    }

    // 9-column GFF3 feature row
    const cols = line.split("\t");
    if (cols.length < 9) {
      outLines.push(line);
      continue;
    }

    const attrCol = cols[8] ?? "";
    const parts = attrCol.split(";").map((pair) => {
      const eq = pair.indexOf("=");
      if (eq === -1) return pair;
      const k = pair.slice(0, eq).trim();
      const v = pair.slice(eq + 1);
      const kl = k.toLowerCase();
      if (!v || isAlreadyMasked(v)) return pair;

      let nextAttrVal = v;
      const scrubbedPath = scrubLocalPath(v);
      if (scrubbedPath) {
        nextAttrVal = propagateTokensInText(ctx, scrubbedPath, curOffset, `attributes.${k}`);
        addGff3Finding(ctx, curOffset, {
          ruleId: "gff3-local-file-path",
          ruleName: "GFF3 Workstation File Path",
          category: "ADDRESS",
          severity: "high",
          value: v,
          replacement: nextAttrVal,
          fieldPath: `attributes.${k}`,
        });
      } else if (/^(?:age|patient_?age|subject_?age)$/i.test(kl) && ctx.capAgeOver89) {
        const age = Number.parseFloat(v);
        if (Number.isFinite(age) && age > 89) {
          nextAttrVal = "90+";
          addGff3Finding(ctx, curOffset, {
            ruleId: "gff3-age-over-89",
            ruleName: "GFF3 Subject Age > 89 (HIPAA Safe Harbor)",
            category: "DOB",
            severity: "critical",
            value: v,
            replacement: nextAttrVal,
            fieldPath: `attributes.${k}`,
          });
        }
      } else if (/^(?:dob|birth_?date)$/i.test(kl)) {
        nextAttrVal = maskDateValue(ctx, v, true);
        addGff3Finding(ctx, curOffset, {
          ruleId: "gff3-birth-date",
          ruleName: "GFF3 Patient Birth Date",
          category: "DOB",
          severity: "critical",
          value: v,
          replacement: nextAttrVal,
          fieldPath: `attributes.${k}`,
        });
      } else if (/^(?:patient_?id|subject_?id|mrn)$/i.test(kl)) {
        recordSensitiveToken(ctx, v, false);
        nextAttrVal = ctx.vault.getToken("MRN", v, ctx.mode);
        addGff3Finding(ctx, curOffset, {
          ruleId: "gff3-patient-id",
          ruleName: "GFF3 Patient ID / MRN",
          category: "MRN",
          severity: "critical",
          value: v,
          replacement: nextAttrVal,
          fieldPath: `attributes.${k}`,
        });
      } else if (/^(?:patient_?name|subject_?name)$/i.test(kl)) {
        recordSensitiveToken(ctx, v, true);
        nextAttrVal = ctx.vault.getToken("PATIENT_NAME", v, ctx.mode);
        addGff3Finding(ctx, curOffset, {
          ruleId: "gff3-patient-name",
          ruleName: "GFF3 Patient Name",
          category: "PATIENT_NAME",
          severity: "critical",
          value: v,
          replacement: nextAttrVal,
          fieldPath: `attributes.${k}`,
        });
      } else if (/^(?:operator|submitter|clinician|hospital|facility)$/i.test(kl)) {
        const isFacility = /^(?:hospital|facility)$/i.test(kl);
        recordSensitiveToken(ctx, v, !isFacility);
        nextAttrVal = ctx.vault.getToken(
          isFacility ? "FACILITY_NAME" : "PRACTITIONER_NAME",
          v,
          ctx.mode,
        );
        addGff3Finding(ctx, curOffset, {
          ruleId: isFacility ? "gff3-facility" : "gff3-contact-person",
          ruleName: `GFF3 ${k}`,
          category: isFacility ? "FACILITY_NAME" : "PRACTITIONER_NAME",
          severity: "high",
          value: v,
          replacement: nextAttrVal,
          fieldPath: `attributes.${k}`,
        });
      } else {
        const scanned = scanAndDeidentifyText(v, ctx, `attributes.${k}`);
        if (scanned.findings.length > 0) {
          nextAttrVal = scanned.output;
          for (const f of scanned.findings) {
            addGff3Finding(ctx, curOffset, {
              ruleId: `gff3-${f.ruleId}`,
              ruleName: `GFF3 Attribute (${f.ruleName})`,
              category: f.category,
              severity: f.severity,
              value: v.slice(f.start, f.end),
              replacement: f.replacement ?? "[REDACTED]",
              fieldPath: `attributes.${k}`,
            });
          }
        }
        nextAttrVal = propagateTokensInText(ctx, nextAttrVal, curOffset, `attributes.${k}`);
      }

      return `${k}=${nextAttrVal}`;
    });

    cols[8] = parts.join(";");
    outLines.push(cols.join("\t"));
  }

  return { output: outLines.join("\n"), findings: ctx.findings };
}

export const SAMPLE_GFF3 = [
  "##gff-version 3",
  "##sequence-region chr17 7661779 7687550",
  "#Patient_Name: Elena Vance",
  "#Patient_ID: MRN-884120",
  "#DOB: 1933-05-12",
  "#Age: 93",
  "#Submitter: Dr. Marcus Bell",
  "#Hospital: Nordic Precision Oncology Core",
  "#Sample_Path: C:\\Users\\mbell\\Sequencing\\Elena_Vance_MRN-884120.gff3",
  "chr17\tensembl\tgene\t7661779\t7687550\t.\t-\t.\tID=gene:TP53;Name=TP53;Dbxref=HGNC:11998;biotype=protein_coding;Patient_ID=MRN-884120;Note=Germline TP53 review for Elena Vance",
  "chr17\tensembl\texon\t7676521\t7676622\t.\t-\t.\tID=exon:TP53.e1;Parent=transcript:ENST00000269305;Operator=Dr. Marcus Bell;Clinical_File=/Users/mbell/Vance_BAM/run1.bam",
  "",
].join("\n");
