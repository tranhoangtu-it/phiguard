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

export interface SamProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface SamContext {
  sourceText: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  secret: string;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  vault: TokenVault;
  findings: PhiFinding[];
  rgIdMap: Map<string, string>;
  smMap: Map<string, string>;
}

const REG_REF = "HIPAA §164.514(b)(2) · GA4GH SAM Sequence Alignment";

function isAlreadyRedactedValue(value: string): boolean {
  const trimmed = value.trim();
  return !trimmed || /^\[[A-Z0-9_]+\](?:\.[A-Za-z0-9.]+)?$/.test(trimmed);
}

function recordSamFinding(
  ctx: SamContext,
  opts: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    value: string;
    replacement: string;
    offset: number;
  },
): void {
  const { line, column } = getLineAndColumn(ctx.sourceText, opts.offset);
  ctx.findings.push({
    ruleId: opts.ruleId,
    ruleName: opts.ruleName,
    category: opts.category,
    severity: opts.severity,
    maskedValue: maskPhiValue(opts.value),
    replacement: opts.replacement,
    start: opts.offset,
    end: opts.offset + opts.value.length,
    line,
    column,
    regulationRef: REG_REF,
  });
}

function mapSamIdentifier(
  category: PhiCategory,
  rawVal: string,
  ruleId: string,
  ruleName: string,
  severity: Severity,
  offset: number,
  ctx: SamContext,
  cache?: Map<string, string>,
): string {
  const trimmed = rawVal.trim();
  if (!trimmed || trimmed === "*" || trimmed === "." || isAlreadyRedactedValue(trimmed)) {
    return rawVal;
  }
  const existing = cache?.get(trimmed);
  const replacement = existing ?? ctx.vault.getToken(category, trimmed, ctx.mode);
  cache?.set(trimmed, replacement);
  recordSamFinding(ctx, {
    ruleId,
    ruleName,
    category,
    severity,
    value: trimmed,
    replacement,
    offset,
  });
  return replacement;
}

function transformSamDate(rawDate: string, offset: number, ctx: SamContext): string {
  const trimmed = rawDate.trim();
  if (!trimmed || trimmed === "." || isAlreadyRedactedValue(trimmed)) return rawDate;
  if (/^1900(?:-01-01)?/.test(trimmed)) return rawDate;

  const isoMatch = trimmed.match(/^(\d{4})-(\d{2})-(\d{2})(.*)$/);
  if (!isoMatch) return rawDate;
  const datePart = `${isoMatch[1]}-${isoMatch[2]}-${isoMatch[3]}`;
  const suffix = isoMatch[4] ?? "";

  let replacement: string;
  if (ctx.mode === "pseudonymize") {
    replacement = ctx.vault.getToken("DATE", trimmed, ctx.mode);
  } else if (ctx.mode === "redact") {
    replacement = datePart.slice(0, 4);
  } else {
    const shifted = shiftIsoDate(
      datePart,
      {
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.referenceYear,
        capAgeOver89: ctx.capAgeOver89,
      },
      false,
    );
    replacement = suffix ? `${shifted}${suffix}` : shifted;
  }

  recordSamFinding(ctx, {
    ruleId: "sam-read-group-date",
    ruleName: "SAM Read Group Date (DT)",
    category: "DATE",
    severity: "high",
    value: trimmed,
    replacement,
    offset,
  });
  return replacement;
}

function replaceKnownSamples(value: string, offset: number, ctx: SamContext): string {
  let out = value;
  for (const [rawSample, mappedSample] of ctx.smMap.entries()) {
    if (!rawSample || !out.includes(rawSample)) continue;
    const idx = out.indexOf(rawSample);
    recordSamFinding(ctx, {
      ruleId: "sam-embedded-sample-id",
      ruleName: "SAM Embedded Sample Identifier",
      category: "MRN",
      severity: "high",
      value: rawSample,
      replacement: mappedSample,
      offset: offset + Math.max(0, idx),
    });
    out = out.split(rawSample).join(mappedSample);
  }
  return out;
}

function scanSamFreeText(rawVal: string, offset: number, ctx: SamContext): string {
  const withSamples = replaceKnownSamples(rawVal, offset, ctx);
  const withDoctors = withSamples.replace(
    /\bDr\.\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2}\b/g,
    (full, matchOffset: number) => {
      if (isAlreadyRedactedValue(full)) return full;
      const rep = ctx.vault.getToken("PRACTITIONER_NAME", full, ctx.mode);
      recordSamFinding(ctx, {
        ruleId: "sam-practitioner-title",
        ruleName: "SAM Titled Clinician Name",
        category: "PRACTITIONER_NAME",
        severity: "high",
        value: full,
        replacement: rep,
        offset: offset + matchOffset,
      });
      return rep;
    },
  );
  const scanned = scanAndDeidentifyText(withDoctors, {
    profile: ctx.profile,
    mode: ctx.mode,
    vault: ctx.vault,
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  });
  for (const f of scanned.findings) {
    const { line, column } = getLineAndColumn(ctx.sourceText, offset + f.start);
    ctx.findings.push({
      ...f,
      start: offset + f.start,
      end: offset + f.end,
      line,
      column,
    });
  }
  return scanned.output;
}

/**
 * Returns true if the text matches GA4GH SAM (Sequence Alignment/Map) format.
 */
export function isSamText(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed || trimmed.startsWith("<") || trimmed.startsWith("{") || trimmed.startsWith("##")) {
    return false;
  }
  const lines = trimmed.split(/\r?\n/).slice(0, 30);
  let hasHd = false;
  let hasSamTagHeader = false;
  let alignmentRows = 0;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith("@HD\t") && /\bVN:\d/.test(line)) {
      hasHd = true;
      continue;
    }
    if (/^@(?:SQ|RG|PG)\t/.test(line) && /\t(?:SN|LN|ID|SM):/.test(line)) {
      hasSamTagHeader = true;
      continue;
    }
    if (line.startsWith("@CO\t")) {
      continue;
    }
    if (!line.startsWith("@")) {
      const cols = line.split("\t");
      if (cols.length >= 11 && /^\d+$/.test(cols[1] ?? "") && /^\d+$/.test(cols[3] ?? "")) {
        alignmentRows += 1;
      }
    }
  }

  return (
    (hasHd && (hasSamTagHeader || alignmentRows >= 1)) || (hasSamTagHeader && alignmentRows >= 1)
  );
}

/**
 * De-identifies SAM headers (@RG, @PG CL, @CO) and alignment tags (RG:Z, CO:Z) while preserving genomic coordinates, CIGARs, and sequences.
 */
export function processSamText(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: SamProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const subjectKey = options.subjectId ?? "sam-subject";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectKey);
  if (mode === "date-shift") {
    vault.recordDateShift(subjectKey, shiftDays);
  }

  const ctx: SamContext = {
    sourceText: input,
    profile,
    mode,
    secret,
    shiftDays,
    referenceYear,
    capAgeOver89,
    vault,
    findings: [],
    rgIdMap: new Map<string, string>(),
    smMap: new Map<string, string>(),
  };

  const lines = input.split(/\r?\n/);
  const outLines: string[] = [];
  let offset = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const lineOffset = offset;
    offset += line.length + (i < lines.length - 1 ? 1 : 0);

    if (!line) {
      outLines.push(line);
      continue;
    }

    if (line.startsWith("@RG\t")) {
      const cols = line.split("\t");
      let cursor = 0;
      const offsets: number[] = [];
      for (const col of cols) {
        offsets.push(lineOffset + cursor);
        cursor += col.length + 1;
      }

      // Parse SM first so downstream tags (LB/DS/etc.) can reuse smMap
      for (let c = 1; c < cols.length; c++) {
        const field = cols[c] ?? "";
        if (field.startsWith("SM:")) {
          const val = field.slice(3);
          const rep = mapSamIdentifier(
            "MRN",
            val,
            "sam-read-group-sample",
            "SAM Read Group Sample (SM)",
            "high",
            (offsets[c] ?? lineOffset) + 3,
            ctx,
            ctx.smMap,
          );
          cols[c] = `SM:${rep}`;
        }
      }

      for (let c = 1; c < cols.length; c++) {
        const field = cols[c] ?? "";
        const fieldOffset = (offsets[c] ?? lineOffset) + 3;
        if (field.startsWith("ID:")) {
          const val = field.slice(3);
          const rep = mapSamIdentifier(
            "ACCOUNT",
            val,
            "sam-read-group-id",
            "SAM Read Group ID",
            "medium",
            fieldOffset,
            ctx,
            ctx.rgIdMap,
          );
          cols[c] = `ID:${rep}`;
        } else if (field.startsWith("LB:")) {
          const val = field.slice(3);
          const rep = mapSamIdentifier(
            "ACCOUNT",
            val,
            "sam-read-group-library",
            "SAM Read Group Library (LB)",
            "medium",
            fieldOffset,
            ctx,
          );
          cols[c] = `LB:${rep}`;
        } else if (field.startsWith("PU:")) {
          const val = field.slice(3);
          const rep = mapSamIdentifier(
            "VEHICLE_DEVICE",
            val,
            "sam-read-group-platform-unit",
            "SAM Platform Unit / Flowcell (PU)",
            "medium",
            fieldOffset,
            ctx,
          );
          cols[c] = `PU:${rep}`;
        } else if (field.startsWith("CN:")) {
          const val = field.slice(3);
          const rep = mapSamIdentifier(
            "FACILITY_NAME",
            val,
            "sam-read-group-center",
            "SAM Sequencing Center (CN)",
            "high",
            fieldOffset,
            ctx,
          );
          cols[c] = `CN:${rep}`;
        } else if (field.startsWith("DT:")) {
          cols[c] = `DT:${transformSamDate(field.slice(3), fieldOffset, ctx)}`;
        } else if (field.startsWith("DS:")) {
          cols[c] = `DS:${scanSamFreeText(field.slice(3), fieldOffset, ctx)}`;
        }
      }
      outLines.push(cols.join("\t"));
      continue;
    }

    if (line.startsWith("@PG\t")) {
      const cols = line.split("\t");
      let cursor = 0;
      for (let c = 0; c < cols.length; c++) {
        const field = cols[c] ?? "";
        const fieldOffset = lineOffset + cursor;
        cursor += field.length + 1;
        if (field.startsWith("CL:")) {
          cols[c] = `CL:${scanSamFreeText(field.slice(3), fieldOffset + 3, ctx)}`;
        }
      }
      outLines.push(cols.join("\t"));
      continue;
    }

    if (line.startsWith("@CO\t")) {
      const body = line.slice(4);
      const bodyOffset = lineOffset + 4;
      const scrubbedLabels = body.replace(
        /\b(Patient|Coordinator|Clinician|Physician|Name|Hospital|Center|Institution)\s*:\s*([^\t·;\n]+?)(?=\s*(?:·|;|$))/gi,
        (full, keyLabel: string, rawVal: string, matchOffset: number) => {
          const valTrim = rawVal.trim();
          if (!valTrim || isAlreadyRedactedValue(valTrim)) return full;
          const isFacility = /^(Hospital|Center|Institution)$/i.test(keyLabel);
          const cat: PhiCategory = isFacility ? "FACILITY_NAME" : "PRACTITIONER_NAME";
          const rep = ctx.vault.getToken(cat, valTrim, mode);
          recordSamFinding(ctx, {
            ruleId: "sam-comment-entity",
            ruleName: `SAM Comment ${keyLabel}`,
            category: cat,
            severity: "high",
            value: valTrim,
            replacement: rep,
            offset: bodyOffset + matchOffset + full.indexOf(valTrim),
          });
          return `${keyLabel}: ${rep}`;
        },
      );
      outLines.push(`@CO\t${scanSamFreeText(scrubbedLabels, bodyOffset, ctx)}`);
      continue;
    }

    if (line.startsWith("@")) {
      outLines.push(line);
      continue;
    }

    const cols = line.split("\t");
    if (cols.length >= 11) {
      let cursor = 0;
      const offsets: number[] = [];
      for (const col of cols) {
        offsets.push(lineOffset + cursor);
        cursor += col.length + 1;
      }

      cols[0] = replaceKnownSamples(cols[0] ?? "", offsets[0] ?? lineOffset, ctx);

      for (let c = 11; c < cols.length; c++) {
        const tag = cols[c] ?? "";
        const tagOffset = offsets[c] ?? lineOffset;
        if (tag.startsWith("RG:Z:")) {
          const rgVal = tag.slice(5);
          const mapped = ctx.rgIdMap.get(rgVal);
          if (mapped && mapped !== rgVal) {
            recordSamFinding(ctx, {
              ruleId: "sam-alignment-rg-tag",
              ruleName: "SAM Alignment RG:Z Tag",
              category: "ACCOUNT",
              severity: "medium",
              value: rgVal,
              replacement: mapped,
              offset: tagOffset + 5,
            });
            cols[c] = `RG:Z:${mapped}`;
          }
        } else if (tag.startsWith("CO:Z:") || tag.startsWith("DS:Z:")) {
          const prefix = tag.slice(0, 5);
          cols[c] = `${prefix}${scanSamFreeText(tag.slice(5), tagOffset + 5, ctx)}`;
        }
      }
      outLines.push(cols.join("\t"));
      continue;
    }

    outLines.push(line);
  }

  return {
    output: outLines.join("\n"),
    findings: ctx.findings,
  };
}

export const SAMPLE_SAM = [
  "@HD\tVN:1.6\tSO:coordinate",
  "@SQ\tSN:chr17\tLN:83257441\tAS:GRCh38",
  "@RG\tID:RG-PT-904\tSM:PAT-904\tLB:LIB-PAT-904-EXOME\tPL:ILLUMINA\tPU:H7K2L.1.ACGT\tCN:St. Jude Genomics Lab\tDT:2026-04-12\tPI:320\tDS:BRCA1 panel for PAT-904 ordered by Dr. Elena Vance (evance@genomics.example.org)",
  "@PG\tID:bwa-mem2\tPN:bwa-mem2\tVN:2.2.1\tCL:bwa mem /data/patients/PAT-904/reads.fq",
  "@CO\tCoordinator: Dr. Elena Vance · SSN 123-45-6789 · DOB 1984-09-21",
  "READ001\t99\tchr17\t43094464\t60\t150M\t=\t43094610\t296\tACGTACGT\tFFFFFFFF\tNM:i:0\tRG:Z:RG-PT-904",
  "READ002\t147\tchr17\t43094610\t60\t150M\t=\t43094464\t-296\tTGCATGCA\tFFFFFFFF\tNM:i:1\tRG:Z:RG-PT-904",
].join("\n");
