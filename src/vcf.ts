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

export interface VcfProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface VcfContext {
  sourceText: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  secret: string;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  vault: TokenVault;
  findings: PhiFinding[];
  knownReplacements: Map<string, string>;
}

const STRUCTURAL_PREFIXES = new Set([
  "##fileformat",
  "##reference",
  "##contig",
  "##info",
  "##format",
  "##filter",
  "##alt",
  "##assembly",
  "##phasing",
  "##bcftools_",
  "##gatkcommandline",
]);

const VCF_PHI_ID_KEYS = new Set([
  "id",
  "sample",
  "samplename",
  "subject",
  "subjectid",
  "patient",
  "patientid",
  "donor",
  "donorid",
  "derived",
  "original",
  "father",
  "mother",
  "parent",
  "child",
  "proband",
  "sibling",
  "twin",
]);

function isAlreadyRedactedValue(value: string): boolean {
  const trimmed = value.trim();
  return !trimmed || /^\[[A-Z0-9_]+\](?:\.[A-Za-z0-9.]+)?$/.test(trimmed);
}

function recordVcfFinding(
  ctx: VcfContext,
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
    regulationRef: "HIPAA §164.514(b)(2) · GA4GH VCF Clinical Header",
  });
}

function splitStructuredPairs(
  inner: string,
): Array<{ key: string; value: string; quoted: boolean }> {
  const entries: Array<{ key: string; value: string; quoted: boolean }> = [];
  let i = 0;
  const n = inner.length;

  while (i < n) {
    while (i < n && (inner[i] === "," || inner[i] === " ")) i++;
    if (i >= n) break;

    const eqIdx = inner.indexOf("=", i);
    if (eqIdx === -1) break;
    const key = inner.slice(i, eqIdx).trim();
    i = eqIdx + 1;

    let quoted = false;
    let value = "";
    if (i < n && inner[i] === '"') {
      quoted = true;
      i++;
      let buf = "";
      while (i < n) {
        const ch = inner[i];
        if (ch === "\\" && i + 1 < n) {
          buf += inner[i + 1];
          i += 2;
        } else if (ch === '"') {
          i++;
          break;
        } else {
          buf += ch;
          i++;
        }
      }
      value = buf;
      while (i < n && inner[i] !== ",") i++;
    } else {
      const commaIdx = inner.indexOf(",", i);
      const endIdx = commaIdx === -1 ? n : commaIdx;
      value = inner.slice(i, endIdx).trim();
      i = endIdx;
    }

    entries.push({ key, value, quoted });
  }
  return entries;
}

function formatStructuredPairs(
  entries: Array<{ key: string; value: string; quoted: boolean }>,
): string {
  return entries
    .map(({ key, value, quoted }) => {
      const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
      const needsQuotes = quoted || /[,\s;]/.test(value);
      return needsQuotes ? `${key}="${escaped}"` : `${key}=${value}`;
    })
    .join(",");
}

function transformVcfDate(
  rawValue: string,
  isBirthDate: boolean,
  offset: number,
  ruleId: string,
  ruleName: string,
  ctx: VcfContext,
): string {
  const trimmed = rawValue.trim();
  if (!trimmed || isAlreadyRedactedValue(trimmed)) return rawValue;
  const category: PhiCategory = isBirthDate ? "DOB" : "DATE";

  let replacement: string;
  if (/^\d{8}$/.test(trimmed)) {
    if (ctx.mode === "pseudonymize") {
      replacement = ctx.vault.getToken(category, trimmed, ctx.mode);
    } else if (ctx.mode === "redact") {
      const year = Number(trimmed.slice(0, 4));
      replacement =
        isBirthDate && ctx.capAgeOver89 && ctx.referenceYear - year > 89
          ? "19000101"
          : trimmed.slice(0, 4);
    } else {
      replacement = shiftCompactDate(
        trimmed,
        {
          shiftDays: ctx.shiftDays,
          referenceYear: ctx.referenceYear,
          capAgeOver89: ctx.capAgeOver89,
        },
        isBirthDate,
      );
    }
  } else if (/^\d{4}-\d{2}-\d{2}/.test(trimmed)) {
    const datePart = trimmed.slice(0, 10);
    if (ctx.mode === "pseudonymize") {
      replacement = ctx.vault.getToken(category, trimmed, ctx.mode);
    } else if (ctx.mode === "redact") {
      const year = Number(datePart.slice(0, 4));
      replacement =
        isBirthDate && ctx.capAgeOver89 && ctx.referenceYear - year > 89
          ? "1900-01-01"
          : datePart.slice(0, 4);
    } else {
      const shifted = shiftIsoDate(
        datePart,
        {
          shiftDays: ctx.shiftDays,
          referenceYear: ctx.referenceYear,
          capAgeOver89: ctx.capAgeOver89,
        },
        isBirthDate,
      );
      replacement =
        isBirthDate && shifted === "1900" ? "1900-01-01" : `${shifted}${trimmed.slice(10)}`;
    }
  } else {
    replacement = ctx.vault.getToken(category, trimmed, ctx.mode);
  }

  recordVcfFinding(ctx, {
    ruleId,
    ruleName,
    category,
    severity: isBirthDate ? "high" : "medium",
    value: trimmed,
    replacement,
    offset,
  });
  return replacement;
}

function registerSampleToken(
  rawId: string,
  ruleId: string,
  ruleName: string,
  offset: number,
  ctx: VcfContext,
): string {
  const trimmed = rawId.trim();
  if (!trimmed || trimmed === "." || isAlreadyRedactedValue(trimmed)) return rawId;

  const existing = ctx.knownReplacements.get(trimmed);
  const replacement = existing ?? ctx.vault.getToken("MRN", trimmed, ctx.mode);
  ctx.knownReplacements.set(trimmed, replacement);
  recordVcfFinding(ctx, {
    ruleId,
    ruleName,
    category: "MRN",
    severity: "high",
    value: trimmed,
    replacement,
    offset,
  });
  return replacement;
}

function processStructuredHeaderLine(line: string, lineOffset: number, ctx: VcfContext): string {
  const ltIdx = line.indexOf("<");
  const gtIdx = line.lastIndexOf(">");
  if (ltIdx === -1 || gtIdx <= ltIdx) return line;

  const prefix = line.slice(0, ltIdx + 1);
  const tagLower = prefix.slice(2, ltIdx).replace(/=$/, "").toLowerCase();
  const inner = line.slice(ltIdx + 1, gtIdx);
  const suffix = line.slice(gtIdx);
  const entries = splitStructuredPairs(inner);

  const isSampleOrPedigree =
    tagLower === "sample" || tagLower === "pedigree" || tagLower === "meta";

  const updated = entries.map((entry) => {
    const keyLower = entry.key.toLowerCase();
    const pairNeedle = `${entry.key}=`;
    const pairOffset = line.indexOf(pairNeedle, ltIdx);
    const valOffset = lineOffset + (pairOffset !== -1 ? pairOffset + pairNeedle.length : ltIdx + 1);

    if (isSampleOrPedigree && VCF_PHI_ID_KEYS.has(keyLower)) {
      const ruleId = tagLower === "pedigree" ? "vcf-pedigree-id" : "vcf-sample-id";
      const ruleName =
        tagLower === "pedigree" ? "VCF Pedigree Family/Relative ID" : "VCF Sample / Subject ID";
      return {
        ...entry,
        value: registerSampleToken(entry.value, ruleId, ruleName, valOffset, ctx),
      };
    }

    if (keyLower === "mrn" || keyLower === "medicalrecordnumber") {
      const replacement = registerSampleToken(
        entry.value,
        "vcf-mrn",
        "VCF Medical Record Number",
        valOffset,
        ctx,
      );
      return { ...entry, value: replacement };
    }

    if (keyLower === "patientname" || keyLower === "name" || keyLower === "personname") {
      const trimmed = entry.value.trim();
      if (!trimmed || isAlreadyRedactedValue(trimmed)) return entry;
      const replacement = ctx.vault.getToken("PATIENT_NAME", trimmed, ctx.mode);
      ctx.knownReplacements.set(trimmed, replacement);
      recordVcfFinding(ctx, {
        ruleId: "vcf-patient-name",
        ruleName: "VCF Sample Patient Name",
        category: "PATIENT_NAME",
        severity: "critical",
        value: trimmed,
        replacement,
        offset: valOffset,
      });
      return { ...entry, value: replacement };
    }

    if (keyLower === "email") {
      const trimmed = entry.value.trim();
      if (!trimmed || isAlreadyRedactedValue(trimmed)) return entry;
      const replacement = ctx.vault.getToken("EMAIL", trimmed, ctx.mode);
      ctx.knownReplacements.set(trimmed, replacement);
      recordVcfFinding(ctx, {
        ruleId: "vcf-contact-email",
        ruleName: "VCF Sample Contact Email",
        category: "EMAIL",
        severity: "high",
        value: trimmed,
        replacement,
        offset: valOffset,
      });
      return { ...entry, value: replacement };
    }

    if (keyLower === "phone" || keyLower === "telephone") {
      const trimmed = entry.value.trim();
      if (!trimmed || isAlreadyRedactedValue(trimmed)) return entry;
      const replacement = ctx.vault.getToken("PHONE", trimmed, ctx.mode);
      ctx.knownReplacements.set(trimmed, replacement);
      recordVcfFinding(ctx, {
        ruleId: "vcf-contact-phone",
        ruleName: "VCF Sample Contact Phone",
        category: "PHONE",
        severity: "high",
        value: trimmed,
        replacement,
        offset: valOffset,
      });
      return { ...entry, value: replacement };
    }

    if (keyLower === "dob" || keyLower === "birthdate" || keyLower === "dateofbirth") {
      return {
        ...entry,
        value: transformVcfDate(
          entry.value,
          true,
          valOffset,
          "vcf-birth-date",
          "VCF Sample Birth Date",
          ctx,
        ),
      };
    }

    if (keyLower === "collectiondate" || keyLower === "sampledate" || keyLower === "date") {
      return {
        ...entry,
        value: transformVcfDate(
          entry.value,
          false,
          valOffset,
          "vcf-collection-date",
          "VCF Sample Collection Date",
          ctx,
        ),
      };
    }

    if (keyLower === "age") {
      const ageNum = Number(entry.value.trim());
      if (ctx.capAgeOver89 && Number.isFinite(ageNum) && ageNum > 89) {
        const replacement =
          ctx.mode === "pseudonymize"
            ? ctx.vault.getToken("DATE", entry.value.trim(), ctx.mode)
            : "90+";
        recordVcfFinding(ctx, {
          ruleId: "vcf-age-over-89",
          ruleName: "VCF Age > 89 Safe Harbor Cap",
          category: "DATE",
          severity: "high",
          value: entry.value.trim(),
          replacement,
          offset: valOffset,
        });
        return { ...entry, value: replacement };
      }
      return entry;
    }

    if (keyLower === "description" || keyLower === "comment" || keyLower === "note") {
      const scanned = scanAndDeidentifyText(entry.value, {
        profile: ctx.profile,
        mode: ctx.mode,
        vault: ctx.vault,
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.referenceYear,
        capAgeOver89: ctx.capAgeOver89,
      });
      for (const f of scanned.findings) {
        const { line: ln, column: col } = getLineAndColumn(ctx.sourceText, valOffset + f.start);
        ctx.findings.push({
          ...f,
          start: valOffset + f.start,
          end: valOffset + f.end,
          line: ln,
          column: col,
        });
      }
      return { ...entry, value: scanned.output };
    }

    return entry;
  });

  return `${prefix}${formatStructuredPairs(updated)}${suffix}`;
}

function applyPropagatedReplacements(text: string, ctx: VcfContext): string {
  if (ctx.knownReplacements.size === 0) return text;
  let out = text;
  const entries = [...ctx.knownReplacements.entries()].sort((a, b) => b[0].length - a[0].length);
  for (const [raw, rep] of entries) {
    if (!raw || raw.length < 3 || raw === rep) continue;
    const escaped = raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`(?<![A-Za-z0-9_])${escaped}(?![A-Za-z0-9_])`, "g");
    out = out.replace(re, rep);
  }
  return out;
}

/**
 * Detects GA4GH Variant Call Format (VCF v4.x) genomic variant files.
 */
export function isVcfText(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;
  if (/^##fileformat=VCF/i.test(trimmed)) return true;
  return /^#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO/m.test(trimmed);
}

/**
 * De-identifies clinical GA4GH VCF headers (`##fileDate`, `##SAMPLE`, `##PEDIGREE`, sample columns)
 * while preserving genomic coordinates (`#CHROM`, `POS`, `REF`, `ALT`, `QUAL`, `FILTER`, `FORMAT` genotypes).
 */
export function processVcfText(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: VcfProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, options.subjectId ?? "vcf");
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? profile === "hipaa";
  if (mode === "date-shift") {
    vault.recordDateShift(options.subjectId ?? "vcf", shiftDays);
  }

  const ctx: VcfContext = {
    sourceText: input,
    profile,
    mode,
    secret,
    shiftDays,
    referenceYear,
    capAgeOver89,
    vault,
    findings: [],
    knownReplacements: new Map(),
  };

  const lines = input.split("\n");
  const outLines: string[] = [];
  let runningOffset = 0;

  for (const rawLine of lines) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    const lineOffset = runningOffset;
    runningOffset += rawLine.length + 1;

    if (line.startsWith("##")) {
      const eqIdx = line.indexOf("=");
      const tagLower = (eqIdx !== -1 ? line.slice(0, eqIdx) : line).toLowerCase();

      if (tagLower === "##filedate") {
        const rawDate = line.slice(eqIdx + 1);
        const rep = transformVcfDate(
          rawDate,
          false,
          lineOffset + eqIdx + 1,
          "vcf-file-date",
          "VCF File Creation Date",
          ctx,
        );
        outLines.push(`##fileDate=${rep}`);
        continue;
      }

      if (
        (tagLower === "##sample" ||
          tagLower === "##pedigree" ||
          tagLower === "##meta" ||
          tagLower === "##contact") &&
        line.includes("<")
      ) {
        outLines.push(processStructuredHeaderLine(line, lineOffset, ctx));
        continue;
      }

      if (!STRUCTURAL_PREFIXES.has(tagLower) && eqIdx !== -1) {
        const val = line.slice(eqIdx + 1);
        const propagated = applyPropagatedReplacements(val, ctx);
        const scanned = scanAndDeidentifyText(propagated, {
          profile,
          mode,
          vault,
          shiftDays,
          referenceYear,
          capAgeOver89,
        });
        for (const f of scanned.findings) {
          const { line: ln, column: col } = getLineAndColumn(
            input,
            lineOffset + eqIdx + 1 + f.start,
          );
          ctx.findings.push({
            ...f,
            start: lineOffset + eqIdx + 1 + f.start,
            end: lineOffset + eqIdx + 1 + f.end,
            line: ln,
            column: col,
          });
        }
        outLines.push(`${line.slice(0, eqIdx + 1)}${scanned.output}`);
        continue;
      }

      outLines.push(line);
      continue;
    }

    if (line.startsWith("#CHROM\t")) {
      const cols = line.split("\t");
      if (cols.length > 9) {
        let colCursor = 0;
        for (let i = 0; i < 9; i++) {
          colCursor += (cols[i]?.length ?? 0) + 1;
        }
        for (let i = 9; i < cols.length; i++) {
          const sampleCol = cols[i] ?? "";
          cols[i] = registerSampleToken(
            sampleCol,
            "vcf-sample-id",
            "VCF Genotype Column Sample ID",
            lineOffset + colCursor,
            ctx,
          );
          colCursor += sampleCol.length + 1;
        }
      }
      outLines.push(cols.join("\t"));
      continue;
    }

    // Variant records: preserve coordinates & alleles; only propagate known sample/patient identifiers
    outLines.push(applyPropagatedReplacements(line, ctx));
  }

  return {
    output: outLines.join("\n"),
    findings: ctx.findings,
  };
}

export const SAMPLE_VCF = [
  "##fileformat=VCFv4.2",
  "##fileDate=20260412",
  "##source=ClinicalWES_Pipeline_v4",
  "##reference=GRCh38",
  "##contig=<ID=chr17,length=83257441>",
  '##INFO=<ID=DP,Number=1,Type=Integer,Description="Approximate read depth">',
  '##FORMAT=<ID=GT,Number=1,Type=String,Description="Genotype">',
  '##FORMAT=<ID=DP,Number=1,Type=Integer,Description="Read Depth">',
  '##SAMPLE=<ID=VCF-SUBJ-804,PatientName="Elena Rostova",MRN=MRN-884210,DOB=1932-05-14,Age=94,Tissue=Blood,Email="elena.rostova@clinic.example.org">',
  "##PEDIGREE=<Derived=VCF-SUBJ-804,Father=PAT-801,Mother=MAT-802>",
  "#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tVCF-SUBJ-804\tPAT-801",
  "chr17\t43094464\trs80357906\tC\tT\t99\tPASS\tDP=118\tGT:DP\t0/1:118\t0/0:95",
].join("\n");
