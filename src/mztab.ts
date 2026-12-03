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

export interface MzTabProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface MzTabContext {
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

const REG_REF = "HIPAA §164.514(b) / HUPO-PSI mzTab Clinical Proteomics Privacy Standard";

const SAFE_META_PREFIXES = [
  "mztab-version",
  "mztab-mode",
  "mztab-type",
  "mztab-id",
  "unit_id",
  "quantification_method",
  "protein_quantification_unit",
  "peptide_quantification_unit",
  "small_molecule_quantification_unit",
  "protein_search_engine_score",
  "peptide_search_engine_score",
  "psm_search_engine_score",
  "smallmolecule_search_engine_score",
  "smallmolecule_feature_search_engine_score",
  "fixed_mod",
  "variable_mod",
  "cv[",
  "database",
  "software[",
];

function isAlreadyMasked(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (/^90\+$/.test(trimmed)) return true;
  if (/^(?:1900-01-01|19000101)$/.test(trimmed)) return true;
  if (/^file:\/\/\/redacted\//i.test(trimmed)) return true;
  return /^\[(?:REDACTED_[A-Z0-9_]+|[A-Z_]+_[A-Za-z0-9]+)\]$/.test(trimmed);
}

function addMzTabFinding(
  ctx: MzTabContext,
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

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function recordSensitiveToken(ctx: MzTabContext, value: string, splitWords = true): void {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length < 3 || isAlreadyMasked(trimmed)) return;
  ctx.sensitiveTokens.add(trimmed);
  if (!splitWords) return;
  for (const part of trimmed.split(/[\s,;()]+/)) {
    const clean = part.trim();
    if (
      clean.length >= 4 &&
      /[A-Za-z]/.test(clean) &&
      !/^(?:file|https?|dr|mr|ms|mrs|prof|clinic|center|hospital|institute)$/i.test(clean)
    ) {
      ctx.sensitiveTokens.add(clean);
    }
  }
}

function propagateSensitiveTokens(
  text: string,
  tokens: Set<string>,
  maskFn: (tok: string) => string,
): { updated: string; replacements: Array<{ original: string; masked: string }> } {
  const replacements: Array<{ original: string; masked: string }> = [];
  if (!text || tokens.size === 0) return { updated: text, replacements };

  const ordered = Array.from(tokens).sort((a, b) => b.length - a.length);
  let updated = text;
  for (const tok of ordered) {
    const escaped = escapeRegExp(tok);
    const re = new RegExp(`(?<![A-Za-z0-9_-])${escaped}(?![A-Za-z0-9_-])`, "gi");
    updated = updated.replace(re, (match) => {
      if (isAlreadyMasked(match)) return match;
      const masked = maskFn(match);
      replacements.push({ original: match, masked });
      return masked;
    });
  }
  return { updated, replacements };
}

function isSafeMetaKey(normKey: string): boolean {
  if (
    SAFE_META_PREFIXES.some((p) => normKey === p || normKey.startsWith(p)) &&
    !normKey.endsWith("-setting")
  ) {
    return true;
  }
  if (/^ms_run\[\d+\]-(?:format|id_format|fragmentation_method|hash|hash_method)$/.test(normKey)) {
    return true;
  }
  if (
    /^(?:sample|study_variable|assay)\[\d+\]-(?:species|tissue|cell_type|disease|assay_refs|sample_ref|quantification_reagent)$/.test(
      normKey,
    )
  ) {
    return true;
  }
  return false;
}

function isOntologyBracketValue(value: string): boolean {
  const trimmed = value.trim();
  if (!/^\[[^,\]]*,\s*[^,\]]*,\s*[^,\]]*,\s*[^\]]*\]$/.test(trimmed)) return false;
  return !/(?:patient|donor|subject|age|dob|birth|email|phone|name)/i.test(trimmed);
}

function maskStructuredDate(ctx: MzTabContext, raw: string, isDob: boolean): string {
  const shiftCfg = {
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  };
  const iso = raw.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (iso) {
    if (ctx.mode === "date-shift") {
      return shiftIsoDate(iso[0], shiftCfg, isDob);
    }
    return isDob ? "1900-01-01" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  const compact = raw.match(/^(\d{4})(\d{2})(\d{2})$/);
  if (compact) {
    if (ctx.mode === "date-shift") {
      return shiftCompactDate(compact[0], shiftCfg, isDob);
    }
    return isDob ? "19000101" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  return ctx.vault.getToken(isDob ? "DOB" : "DATE", raw, ctx.mode);
}

/**
 * Returns true if the input matches HUPO-PSI mzTab tabular proteomics/metabolomics structure.
 */
export function isMzTabText(input: string): boolean {
  const lines = input.split(/\r?\n/).slice(0, 60);
  let hasMzTabVersionOrMode = false;
  let mtdCount = 0;
  let hasDataHeader = false;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("MTD\t")) {
      mtdCount += 1;
      if (
        /^MTD\t(?:mzTab-version|mzTab-mode|mzTab-type|mzTab-ID|contact\[\d+\]|ms_run\[\d+\]|sample\[\d+\])\b/i.test(
          line,
        )
      ) {
        hasMzTabVersionOrMode = true;
      }
    } else if (/^(?:PRH|PEH|PSH|SMH|SFH|SEH)\t/.test(line)) {
      hasDataHeader = true;
    }
  }
  return hasMzTabVersionOrMode || (mtdCount >= 2 && hasDataHeader);
}

/**
 * De-identifies PHI inside HUPO-PSI mzTab (`MTD` metadata & `COM` comments) while preserving
 * ontology accessions, MS instrument terms, and quantitative `PRT`/`PEP`/`PSM`/`SML` rows.
 */
export function processMzTabText(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: MzTabProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const newline = input.includes("\r\n") ? "\r\n" : "\n";
  const lines = input.split(/\r?\n/);
  const subjectId = options.subjectId ?? "mztab-study";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectId);
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 !== false;

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const ctx: MzTabContext = {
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

  // Pass 1: discover contact/patient/donor/sample PII tokens for cross-field propagation
  for (const line of lines) {
    if (line.startsWith("COM\t")) {
      const body = line.slice(4);
      const scanned = scanAndDeidentifyText(body, {
        profile,
        mode,
        vault,
        shiftDays,
        referenceYear,
        capAgeOver89,
      });
      for (const f of scanned.findings) {
        recordSensitiveToken(ctx, body.slice(f.start, f.end), false);
      }
      for (const m of body.matchAll(
        /\b(?:patient|donor|subject|from|for)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})\b/g,
      )) {
        if (m[1]) recordSensitiveToken(ctx, m[1], true);
      }
      for (const m of body.matchAll(/\b(?:MRN-[A-Z0-9-]+|(?:MRN|ID)[:\s#]+([A-Z0-9-]{4,24}))\b/g)) {
        recordSensitiveToken(ctx, m[1] ?? m[0], false);
      }
      continue;
    }
    if (!line.startsWith("MTD\t")) continue;
    const parts = line.split("\t");
    if (parts.length < 3) continue;
    const key = parts[1] ?? "";
    const normKey = key.trim().toLowerCase();
    const val = parts.slice(2).join("\t");
    if (isSafeMetaKey(normKey) || isAlreadyMasked(val) || isOntologyBracketValue(val)) continue;

    if (
      /^contact\[\d+\]-(?:name|email)$/.test(normKey) ||
      /(?:patient|donor|subject|clinician|author|curator|investigator)_?(?:name|id)\b/.test(normKey)
    ) {
      recordSensitiveToken(ctx, val, normKey.endsWith("-name") || normKey.endsWith("_name"));
    } else if (/^contact\[\d+\]-affiliation$/.test(normKey)) {
      recordSensitiveToken(ctx, val, false);
    }

    for (const m of val.matchAll(
      /\b(?:patient|donor|subject|from|for)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})\b/g,
    )) {
      if (m[1]) recordSensitiveToken(ctx, m[1], true);
    }
    for (const m of val.matchAll(/\b(?:MRN-[A-Z0-9-]+|(?:MRN|ID)[:\s#]+([A-Z0-9-]{4,24}))\b/g)) {
      recordSensitiveToken(ctx, m[1] ?? m[0], false);
    }

    const scanned = scanAndDeidentifyText(val, {
      profile,
      mode,
      vault,
      shiftDays,
      referenceYear,
      capAgeOver89,
    });
    for (const f of scanned.findings) {
      recordSensitiveToken(ctx, val.slice(f.start, f.end), false);
    }
  }

  // Pass 2: mask MTD and COM lines while keeping quantitative proteomics/metabolomics rows intact
  let lineOffset = 0;
  const outLines = lines.map((line) => {
    const curOffset = lineOffset;
    lineOffset += line.length + newline.length;

    if (line.startsWith("COM\t")) {
      const body = line.slice(4);
      const scanned = scanAndDeidentifyText(body, {
        profile,
        mode,
        vault,
        shiftDays,
        referenceYear,
        capAgeOver89,
      });
      for (const f of scanned.findings) {
        addMzTabFinding(ctx, curOffset + 4 + f.start, {
          ruleId: `mztab-com-${f.ruleId}`,
          ruleName: `mzTab Comment ${f.ruleName}`,
          category: f.category,
          severity: f.severity,
          value: body.slice(f.start, f.end),
          replacement: f.replacement ?? "[REDACTED]",
          fieldPath: "COM",
        });
      }
      const prop = propagateSensitiveTokens(scanned.output, ctx.sensitiveTokens, (tok) =>
        vault.getToken("PATIENT_NAME", tok, mode),
      );
      for (const r of prop.replacements) {
        addMzTabFinding(ctx, curOffset + 4, {
          ruleId: "mztab-com-cross-field",
          ruleName: "mzTab Comment Cross-Field PII",
          category: "PATIENT_NAME",
          severity: "high",
          value: r.original,
          replacement: r.masked,
          fieldPath: "COM",
        });
      }
      return `COM\t${prop.updated}`;
    }

    if (!line.startsWith("MTD\t")) {
      return line;
    }

    const parts = line.split("\t");
    if (parts.length < 3) return line;
    const rawKey = parts[1] ?? "";
    const normKey = rawKey.trim().toLowerCase();
    const rawVal = parts.slice(2).join("\t");
    const valOffset = curOffset + 4 + rawKey.length + 1;

    if (isSafeMetaKey(normKey) || isAlreadyMasked(rawVal) || isOntologyBracketValue(rawVal)) {
      return line;
    }

    let updatedVal = rawVal;

    const customAgeMatch = rawVal.match(
      /^(\[[^,\]]*,\s*[^,\]]*,\s*(?:patient_age|age_at_diagnosis|age)\s*,\s*)(\d{1,3})(\s*\])$/i,
    );
    if (customAgeMatch) {
      const numericAge = Number(customAgeMatch[2]);
      if (ctx.capAgeOver89 && numericAge > 89) {
        updatedVal = `${customAgeMatch[1]}90+${customAgeMatch[3]}`;
        addMzTabFinding(ctx, valOffset, {
          ruleId: "mztab-age-over-89",
          ruleName: "HIPAA Safe Harbor Age > 89 Cap",
          category: "DOB",
          severity: "high",
          value: customAgeMatch[2] ?? String(numericAge),
          replacement: "90+",
          fieldPath: rawKey,
        });
        return `MTD\t${rawKey}\t${updatedVal}`;
      }
      return line;
    }

    if (
      /^contact\[\d+\]-name$/.test(normKey) ||
      /(?:patient|donor|subject|clinician|author|investigator)_?name/.test(normKey)
    ) {
      const isPatient = /(?:patient|donor|subject)/.test(normKey);
      const masked = vault.getToken(isPatient ? "PATIENT_NAME" : "PRACTITIONER_NAME", rawVal, mode);
      addMzTabFinding(ctx, valOffset, {
        ruleId: "mztab-contact-name",
        ruleName: "mzTab Contact / Subject Name",
        category: isPatient ? "PATIENT_NAME" : "PRACTITIONER_NAME",
        severity: "high",
        value: rawVal,
        replacement: masked,
        fieldPath: rawKey,
      });
      updatedVal = masked;
    } else if (/^contact\[\d+\]-email$/.test(normKey)) {
      const masked = vault.getToken("EMAIL", rawVal, mode);
      addMzTabFinding(ctx, valOffset, {
        ruleId: "mztab-contact-email",
        ruleName: "mzTab Contact Email",
        category: "EMAIL",
        severity: "high",
        value: rawVal,
        replacement: masked,
        fieldPath: rawKey,
      });
      updatedVal = masked;
    } else if (
      /^contact\[\d+\]-affiliation$/.test(normKey) ||
      /(?:institution|hospital|facility|center)/.test(normKey)
    ) {
      const masked = vault.getToken("FACILITY_NAME", rawVal, mode);
      addMzTabFinding(ctx, valOffset, {
        ruleId: "mztab-affiliation",
        ruleName: "mzTab Clinical Affiliation",
        category: "FACILITY_NAME",
        severity: "medium",
        value: rawVal,
        replacement: masked,
        fieldPath: rawKey,
      });
      updatedVal = masked;
    } else if (/^ms_run\[\d+\]-location$/.test(normKey)) {
      const extMatch = rawVal.match(/\.([A-Za-z0-9]+)$/);
      const safeExt = extMatch ? `.${extMatch[1]}` : ".mzML";
      const runTag = normKey.replace(/[^a-z0-9]+/g, "_");
      const masked =
        mode === "redact"
          ? `file:///redacted/${runTag}${safeExt}`
          : vault.getToken("ADDRESS", rawVal, mode);
      addMzTabFinding(ctx, valOffset, {
        ruleId: "mztab-ms-run-location",
        ruleName: "mzTab MS Run File Path PHI",
        category: "ADDRESS",
        severity: "high",
        value: rawVal,
        replacement: masked,
        fieldPath: rawKey,
      });
      updatedVal = masked;
    } else if (/age(?:_at_diagnosis)?\]?$/.test(normKey) && /^\d{1,3}$/.test(rawVal.trim())) {
      const numericAge = Number(rawVal.trim());
      if (ctx.capAgeOver89 && numericAge > 89) {
        updatedVal = "90+";
        addMzTabFinding(ctx, valOffset, {
          ruleId: "mztab-age-over-89",
          ruleName: "HIPAA Safe Harbor Age > 89 Cap",
          category: "DOB",
          severity: "high",
          value: rawVal,
          replacement: updatedVal,
          fieldPath: rawKey,
        });
      }
    } else if (/(?:dob|birth_?date|date_of_birth|collection_?date|diagnosis_?date)/.test(normKey)) {
      const isDob = /(?:dob|birth)/.test(normKey);
      updatedVal = maskStructuredDate(ctx, rawVal, isDob);
      addMzTabFinding(ctx, valOffset, {
        ruleId: isDob ? "mztab-dob" : "mztab-date",
        ruleName: isDob ? "mzTab Patient DOB" : "mzTab Clinical Date",
        category: isDob ? "DOB" : "DATE",
        severity: "high",
        value: rawVal,
        replacement: updatedVal,
        fieldPath: rawKey,
      });
    } else if (
      /(?:patient|donor|subject|sample).*_?id\]?$/.test(normKey) &&
      !/mztab-id|unit_id/i.test(normKey)
    ) {
      const masked = vault.getToken("MRN", rawVal, mode);
      addMzTabFinding(ctx, valOffset, {
        ruleId: "mztab-subject-id",
        ruleName: "mzTab Subject / Donor Identifier",
        category: "MRN",
        severity: "critical",
        value: rawVal,
        replacement: masked,
        fieldPath: rawKey,
      });
      updatedVal = masked;
    } else {
      const scanned = scanAndDeidentifyText(rawVal, {
        profile,
        mode,
        vault,
        shiftDays,
        referenceYear,
        capAgeOver89,
      });
      for (const f of scanned.findings) {
        addMzTabFinding(ctx, valOffset + f.start, {
          ruleId: `mztab-${f.ruleId}`,
          ruleName: `mzTab ${f.ruleName}`,
          category: f.category,
          severity: f.severity,
          value: rawVal.slice(f.start, f.end),
          replacement: f.replacement ?? "[REDACTED]",
          fieldPath: rawKey,
        });
      }
      const prop = propagateSensitiveTokens(scanned.output, ctx.sensitiveTokens, (tok) =>
        vault.getToken("PATIENT_NAME", tok, mode),
      );
      for (const r of prop.replacements) {
        addMzTabFinding(ctx, valOffset, {
          ruleId: "mztab-cross-field",
          ruleName: "mzTab Cross-Field PHI Propagation",
          category: "PATIENT_NAME",
          severity: "high",
          value: r.original,
          replacement: r.masked,
          fieldPath: rawKey,
        });
      }
      updatedVal = prop.updated;
    }

    return `MTD\t${rawKey}\t${updatedVal}`;
  });

  return {
    output: outLines.join(newline),
    findings: ctx.findings,
  };
}

export const SAMPLE_MZTAB = [
  "COM\tSerum proteomics panel for patient Elena Vance (MRN-884120) collected at Nordic Biomarker Clinic",
  "MTD\tmzTab-version\t1.0.0",
  "MTD\tmzTab-mode\tSummary",
  "MTD\tmzTab-type\tQuantification",
  "MTD\tmzTab-ID\tONCO-PROT-2025",
  "MTD\ttitle\tPlasma Proteomics Biomarker Cohort for Elena Vance (ID MRN-884120)",
  "MTD\tdescription\tLC-MS/MS serum validation for patient DOB 1933-05-14, contact 617-555-0194",
  "MTD\tcontact[1]-name\tDr. Marcus Bell",
  "MTD\tcontact[1]-email\tmarcus.bell@nordic-biomarkers.org",
  "MTD\tcontact[1]-affiliation\tNordic Biomarker Clinic",
  "MTD\tsample[1]-species[1]\t[NEWT, 9606, Homo sapiens (Human), ]",
  "MTD\tsample[1]-tissue[1]\t[BTO, BTO:0000131, blood plasma, ]",
  "MTD\tsample[1]-custom[1]\t[, , patient_age, 92]",
  "MTD\tsample[1]-description\tPre-treatment plasma from Elena Vance (MRN-884120) evaluated by Dr. Marcus Bell",
  "MTD\tms_run[1]-format\t[MS, MS:1000584, mzML file, ]",
  "MTD\tms_run[1]-location\tfile:///data/clinical/Elena_Vance_MRN884120/serum_run01.mzML",
  "PRH\taccession\tdescription\ttaxid\tspecies\tdatabase\tdatabase_version\tprotein_abundance_assay[1]",
  "PRT\tP04637\tCellular tumor antigen p53\t9606\tHomo sapiens\tUniProtKB\t2025_01\t42150.8",
].join("\n");
