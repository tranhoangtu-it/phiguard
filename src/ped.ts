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

export interface PedProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface PedContext {
  sourceText: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  secret: string;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  vault: TokenVault;
  findings: PhiFinding[];
  idMap: Map<string, string>;
}

const VALID_SEX = new Set(["0", "1", "2"]);
const VALID_PHENOTYPE = new Set(["-9", "0", "1", "2"]);

function isAlreadyRedactedValue(value: string): boolean {
  const trimmed = value.trim();
  return !trimmed || /^\[[A-Z0-9_]+\](?:\.[A-Za-z0-9.]+)?$/.test(trimmed);
}

function recordPedFinding(
  ctx: PedContext,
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
    regulationRef: "HIPAA §164.514(b)(2) · PLINK/LINKAGE Clinical Pedigree",
  });
}

function mapPedIdentifier(
  rawId: string,
  ruleId: string,
  ruleName: string,
  offset: number,
  ctx: PedContext,
): string {
  const trimmed = rawId.trim();
  if (!trimmed || trimmed === "0" || trimmed === "." || isAlreadyRedactedValue(trimmed)) {
    return rawId;
  }
  const existing = ctx.idMap.get(trimmed);
  const replacement = existing ?? ctx.vault.getToken("MRN", trimmed, ctx.mode);
  ctx.idMap.set(trimmed, replacement);
  recordPedFinding(ctx, {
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

function transformPedDate(
  rawDate: string,
  isBirthDate: boolean,
  offset: number,
  ctx: PedContext,
): string {
  const trimmed = rawDate.trim();
  if (!trimmed || trimmed === "." || isAlreadyRedactedValue(trimmed)) return rawDate;
  if (/^1900(?:-01-01)?$/.test(trimmed)) return rawDate;

  const isoMatch = trimmed.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!isoMatch) return rawDate;
  const datePart = trimmed.slice(0, 10);
  const year = Number(isoMatch[1]);
  const category: PhiCategory = isBirthDate ? "DOB" : "DATE";

  let replacement: string;
  if (ctx.mode === "pseudonymize") {
    replacement = ctx.vault.getToken(category, trimmed, ctx.mode);
  } else if (ctx.mode === "redact") {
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

  recordPedFinding(ctx, {
    ruleId: isBirthDate ? "ped-birth-date" : "ped-clinical-date",
    ruleName: isBirthDate ? "Pedigree Birth Date" : "Pedigree Clinical Date",
    category,
    severity: "high",
    value: trimmed,
    replacement,
    offset,
  });
  return replacement;
}

/**
 * Detects PLINK / LINKAGE clinical genetics pedigree (`.ped` / `.fam`) payloads.
 */
export function isPedText(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;
  if (
    /^#(?:FID|Family_?ID)\s+(?:IID|Individual_?ID)\s+(?:PID|Paternal_?ID|Father)/im.test(trimmed)
  ) {
    return true;
  }

  const lines = trimmed.split(/\r?\n/);
  let pedRows = 0;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const cols = line.split(/[\t ]+/);
    if (cols.length < 6) return false;
    const fid = cols[0] ?? "";
    const iid = cols[1] ?? "";
    const sex = cols[4] ?? "";
    const pheno = cols[5] ?? "";
    if (!fid || !iid || !VALID_SEX.has(sex) || !VALID_PHENOTYPE.has(pheno)) {
      return false;
    }
    pedRows++;
  }
  return pedRows >= 2;
}

/**
 * De-identifies PLINK/LINKAGE `.ped`/`.fam` pedigrees preserving parent-child linkage (`0` preserved),
 * sex/phenotype codes, and optional allele columns while handling optional DOB/Age/comment PHI.
 */
export function processPedText(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: PedProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, options.subjectId ?? "ped");
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? profile === "hipaa";
  if (mode === "date-shift") {
    vault.recordDateShift(options.subjectId ?? "ped", shiftDays);
  }

  const ctx: PedContext = {
    sourceText: input,
    profile,
    mode,
    secret,
    shiftDays,
    referenceYear,
    capAgeOver89,
    vault,
    findings: [],
    idMap: new Map(),
  };

  const lines = input.split("\n");
  const outLines: string[] = [];
  let runningOffset = 0;
  let colNamesLower: string[] = [];

  for (const rawLine of lines) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    const lineOffset = runningOffset;
    runningOffset += rawLine.length + 1;

    if (!line.trim()) {
      outLines.push(line);
      continue;
    }

    if (line.startsWith("#")) {
      if (/^#(?:FID|Family_?ID)\b/i.test(line)) {
        colNamesLower = line
          .slice(1)
          .trim()
          .split(/\t+| +/)
          .map((c) => c.trim().toLowerCase());
        outLines.push(line);
        continue;
      }

      let commentText = line;
      const labelRe =
        /\b(Coordinator|Physician|Clinician|Doctor|Investigator|Patient(?:\s*Name)?)\s*:\s*([^·\t\r\n(]+)/gi;
      commentText = commentText.replace(
        labelRe,
        (full, keyLabel: string, rawVal: string, matchOffset: number) => {
          const valTrim = rawVal.trim();
          if (!valTrim || isAlreadyRedactedValue(valTrim)) return full;
          const isPatient = /patient/i.test(keyLabel);
          const cat: PhiCategory = isPatient ? "PATIENT_NAME" : "PRACTITIONER_NAME";
          const rep = vault.getToken(cat, valTrim, mode);
          const trailingWs = rawVal.slice(rawVal.trimEnd().length);
          recordPedFinding(ctx, {
            ruleId: isPatient ? "ped-comment-patient" : "ped-comment-staff",
            ruleName: isPatient ? "Pedigree Comment Patient Name" : "Pedigree Comment Staff Name",
            category: cat,
            severity: "high",
            value: valTrim,
            replacement: rep,
            offset: lineOffset + matchOffset + full.indexOf(valTrim),
          });
          return `${keyLabel}: ${rep}${trailingWs}`;
        },
      );

      const scanned = scanAndDeidentifyText(commentText, {
        profile,
        mode,
        vault,
        shiftDays,
        referenceYear,
        capAgeOver89,
      });
      for (const f of scanned.findings) {
        const { line: ln, column: col } = getLineAndColumn(input, lineOffset + f.start);
        ctx.findings.push({
          ...f,
          start: lineOffset + f.start,
          end: lineOffset + f.end,
          line: ln,
          column: col,
        });
      }
      outLines.push(scanned.output);
      continue;
    }

    const sep = line.includes("\t") ? "\t" : " ";
    const cols = line.split(sep);
    if (cols.length >= 6) {
      let cursor = 0;
      const offsets: number[] = [];
      for (const c of cols) {
        offsets.push(lineOffset + cursor);
        cursor += c.length + 1;
      }

      cols[0] = mapPedIdentifier(
        cols[0] ?? "",
        "ped-family-id",
        "Pedigree Family ID (FID)",
        offsets[0] ?? lineOffset,
        ctx,
      );
      cols[1] = mapPedIdentifier(
        cols[1] ?? "",
        "ped-individual-id",
        "Pedigree Individual ID (IID)",
        offsets[1] ?? lineOffset,
        ctx,
      );
      cols[2] = mapPedIdentifier(
        cols[2] ?? "",
        "ped-paternal-id",
        "Pedigree Paternal ID (PID)",
        offsets[2] ?? lineOffset,
        ctx,
      );
      cols[3] = mapPedIdentifier(
        cols[3] ?? "",
        "ped-maternal-id",
        "Pedigree Maternal ID (MAT)",
        offsets[3] ?? lineOffset,
        ctx,
      );

      for (let i = 6; i < cols.length; i++) {
        const headerName = colNamesLower[i] ?? "";
        const val = cols[i] ?? "";
        const colOffset = offsets[i] ?? lineOffset;

        if (headerName === "dob" || headerName === "birthdate" || /^\d{4}-\d{2}-\d{2}$/.test(val)) {
          cols[i] = transformPedDate(val, true, colOffset, ctx);
        } else if (headerName === "age") {
          const ageNum = Number.parseInt(val, 10);
          if (capAgeOver89 && Number.isFinite(ageNum) && ageNum > 89) {
            const rep = mode === "pseudonymize" ? vault.getToken("DATE", val, mode) : "90+";
            recordPedFinding(ctx, {
              ruleId: "ped-age-over-89",
              ruleName: "Pedigree Age > 89 Safe Harbor Cap",
              category: "DATE",
              severity: "high",
              value: val,
              replacement: rep,
              offset: colOffset,
            });
            cols[i] = rep;
          }
        } else if (
          headerName === "patientname" ||
          headerName === "name" ||
          headerName === "mrn" ||
          headerName === "email"
        ) {
          const cat: PhiCategory =
            headerName === "email" ? "EMAIL" : headerName === "mrn" ? "MRN" : "PATIENT_NAME";
          const trimmed = val.trim();
          if (trimmed && !isAlreadyRedactedValue(trimmed)) {
            const rep = vault.getToken(cat, trimmed, mode);
            recordPedFinding(ctx, {
              ruleId: `ped-${headerName}`,
              ruleName: `Pedigree ${headerName.toUpperCase()}`,
              category: cat,
              severity: "high",
              value: trimmed,
              replacement: rep,
              offset: colOffset,
            });
            cols[i] = rep;
          }
        }
      }
      outLines.push(cols.join(sep));
      continue;
    }

    outLines.push(line);
  }

  return {
    output: outLines.join("\n"),
    findings: ctx.findings,
  };
}

export const SAMPLE_PED = [
  "#Cohort: Rare Neurogenetics Trio · Coordinator: Dr. Marcus Vance (mvance@genetics.example.org)",
  "#FID\tIID\tPID\tMAT\tSEX\tPHENOTYPE\tDOB\tAge\tBRCA1_rs80357906",
  "FAM-801\tPROBAND-801\tPAT-800\tMAT-799\t2\t2\t1931-05-14\t95\tC T",
  "FAM-801\tPAT-800\t0\t0\t1\t1\t1903-02-11\t93\tC C",
  "FAM-801\tMAT-799\t0\t0\t2\t1\t1905-07-08\t91\tC T",
].join("\n");
