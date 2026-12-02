import { generalizeHipaaZip } from "./checksums.js";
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

export interface OmopProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

const OMOP_TABLE_KEYS = new Set([
  "person",
  "visit_occurrence",
  "condition_occurrence",
  "measurement",
  "observation",
  "note",
  "death",
  "location",
  "provider",
  "care_site",
  "drug_exposure",
  "procedure_occurrence",
  "specimen",
]);

const OMOP_ROW_MARKER_KEYS = new Set([
  "gender_concept_id",
  "year_of_birth",
  "person_source_value",
  "visit_concept_id",
  "visit_start_date",
  "visit_start_datetime",
  "condition_concept_id",
  "condition_start_date",
  "measurement_concept_id",
  "measurement_date",
  "observation_concept_id",
  "observation_date",
  "note_text",
  "note_date",
  "note_type_concept_id",
  "death_date",
  "drug_concept_id",
  "procedure_concept_id",
]);

const OMOP_ENTITY_MARKER_KEYS = new Set(["provider_id", "care_site_id", "location_id"]);

const CLINICAL_DATE_FIELDS = new Set([
  "visit_start_date",
  "visit_start_datetime",
  "visit_end_date",
  "visit_end_datetime",
  "condition_start_date",
  "condition_start_datetime",
  "condition_end_date",
  "condition_end_datetime",
  "measurement_date",
  "measurement_datetime",
  "observation_date",
  "observation_datetime",
  "note_date",
  "note_datetime",
  "death_date",
  "death_datetime",
  "drug_exposure_start_date",
  "drug_exposure_end_date",
  "procedure_date",
]);

const STRING_PHI_FIELD_SPEC: Record<
  string,
  {
    category: PhiCategory;
    ruleId: string;
    ruleName: string;
    severity: Severity;
    regulationRef: string;
  }
> = {
  person_source_value: {
    category: "MRN",
    ruleId: "omop-person-source",
    ruleName: "OMOP Person Source Identifier",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
  },
  provider_name: {
    category: "PRACTITIONER_NAME",
    ruleId: "omop-provider-name",
    ruleName: "OMOP Provider Name",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  provider_source_value: {
    category: "NPI",
    ruleId: "omop-provider-source",
    ruleName: "OMOP Provider Source ID",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
  },
  npi: {
    category: "NPI",
    ruleId: "omop-provider-npi",
    ruleName: "OMOP Provider NPI",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
  },
  dea: {
    category: "DEA",
    ruleId: "omop-provider-dea",
    ruleName: "OMOP Provider DEA",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
  },
  care_site_name: {
    category: "FACILITY_NAME",
    ruleId: "omop-care-site-name",
    ruleName: "OMOP Care Site Name",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
  },
  care_site_source_value: {
    category: "FACILITY_NAME",
    ruleId: "omop-care-site-source",
    ruleName: "OMOP Care Site Source ID",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
  },
  address_1: {
    category: "ADDRESS",
    ruleId: "omop-location-address",
    ruleName: "OMOP Street Address Line 1",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  address_2: {
    category: "ADDRESS",
    ruleId: "omop-location-address2",
    ruleName: "OMOP Street Address Line 2",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  city: {
    category: "ADDRESS",
    ruleId: "omop-location-city",
    ruleName: "OMOP City Subdivision",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  county: {
    category: "ADDRESS",
    ruleId: "omop-location-county",
    ruleName: "OMOP County Subdivision",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  location_source_value: {
    category: "ADDRESS",
    ruleId: "omop-location-source",
    ruleName: "OMOP Location Source Value",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isOmopRowObject(value: unknown): boolean {
  if (!isPlainRecord(value)) return false;
  if (typeof value.resourceType === "string") return false;
  const keys = Object.keys(value);
  if ("person_id" in value && keys.some((k) => OMOP_ROW_MARKER_KEYS.has(k))) {
    return true;
  }
  return (
    keys.some((k) => OMOP_ENTITY_MARKER_KEYS.has(k)) &&
    keys.some(
      (k) => k in STRING_PHI_FIELD_SPEC || k === "zip" || k === "latitude" || k === "longitude",
    )
  );
}

function isAlreadyRedactedToken(value: string): boolean {
  const trimmed = value.trim();
  return !trimmed || /^\[[A-Z0-9_]+\]$/.test(trimmed);
}

function isYearOnlyDate(value: string): boolean {
  return /^\d{4}$/.test(value.trim());
}

function isGeneralizedHipaaZip(value: string): boolean {
  const trimmed = value.trim();
  return isAlreadyRedactedToken(trimmed) || trimmed === "00000" || /^\d{3}00$/.test(trimmed);
}

function locateFieldOffset(
  sourceText: string,
  fieldKey: string,
  rawValue: string | number,
): { start: number; end: number } {
  const quotedPattern = `"${fieldKey}"`;
  const keyIdx = sourceText.indexOf(quotedPattern);
  const needle = typeof rawValue === "string" ? JSON.stringify(rawValue) : String(rawValue);
  if (keyIdx !== -1) {
    const valIdx = sourceText.indexOf(needle, keyIdx + quotedPattern.length);
    if (valIdx !== -1) {
      return { start: valIdx, end: valIdx + needle.length };
    }
  }
  const fallbackIdx = sourceText.indexOf(String(rawValue));
  if (fallbackIdx !== -1) {
    return { start: fallbackIdx, end: fallbackIdx + String(rawValue).length };
  }
  return { start: 0, end: 0 };
}

function pushOmopFinding(
  findings: PhiFinding[],
  sourceText: string,
  opts: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    regulationRef: string;
    rawValue: string | number;
    replacement: string;
    fieldPath: string;
  },
): void {
  const { start, end } = locateFieldOffset(
    sourceText,
    opts.fieldPath.split(".").pop() ?? "",
    opts.rawValue,
  );
  const { line, column } = getLineAndColumn(sourceText, start);
  findings.push({
    ruleId: opts.ruleId,
    ruleName: opts.ruleName,
    category: opts.category,
    severity: opts.severity,
    regulationRef: opts.regulationRef,
    line,
    column,
    start,
    end,
    maskedValue: maskPhiValue(String(opts.rawValue)),
    replacement: opts.replacement,
    fieldPath: opts.fieldPath,
  });
}

function transformIsoDateOrDatetime(
  raw: string,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
  vault: TokenVault,
): string {
  const trimmed = raw.trim();
  const match = trimmed.match(/^(\d{4}-\d{2}-\d{2})(.*)$/);
  if (!match) {
    return vault.getToken(isBirthDate ? "DOB" : "DATE", trimmed, mode);
  }
  const datePart = match[1] ?? "";
  const timeSuffix = match[2] ?? "";

  if (mode === "redact") {
    if (isBirthDate) {
      const birthYear = Number(datePart.slice(0, 4));
      if (capAgeOver89 && Number.isFinite(birthYear) && referenceYear - birthYear > 89) {
        return "1900-01-01";
      }
      return datePart.slice(0, 4);
    }
    return datePart.slice(0, 4);
  }

  if (mode === "pseudonymize") {
    return vault.getToken(isBirthDate ? "DOB" : "DATE", trimmed, mode);
  }

  const shifted = shiftIsoDate(datePart, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
  if (isBirthDate && (shifted === "1900" || shifted === "1900-01-01")) {
    return "1900-01-01";
  }
  return `${shifted}${timeSuffix}`;
}

function transformOmopRow(
  row: Record<string, unknown>,
  rowPath: string,
  sourceText: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  findings: PhiFinding[],
  options: OmopProcessOptions,
): Record<string, unknown> {
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const personKey =
    row.person_id !== undefined && row.person_id !== null
      ? `omop-person-${String(row.person_id)}`
      : (options.subjectId ?? "omop-subject");
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, personKey);

  if (mode === "date-shift") {
    vault.recordDateShift(personKey, shiftDays);
  }

  const out: Record<string, unknown> = { ...row };

  // Handle year_of_birth / month_of_birth / day_of_birth / birth_datetime
  const rawYob =
    typeof out.year_of_birth === "number" && Number.isFinite(out.year_of_birth)
      ? out.year_of_birth
      : typeof out.birth_datetime === "string" && /^\d{4}/.test(out.birth_datetime)
        ? Number(out.birth_datetime.slice(0, 4))
        : undefined;
  const over89 =
    rawYob !== undefined && rawYob > 1900 && capAgeOver89 && referenceYear - rawYob > 89;

  if (typeof out.year_of_birth === "number" && over89) {
    out.year_of_birth = 1900;
    pushOmopFinding(findings, sourceText, {
      ruleId: "hipaa-dob-over-89",
      ruleName: "OMOP Birth Year (>89 Safe Harbor Cap)",
      category: "DOB",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
      rawValue: rawYob,
      replacement: "1900",
      fieldPath: `${rowPath}.year_of_birth`,
    });
  }

  if (typeof out.month_of_birth === "number") {
    const origMonth = out.month_of_birth;
    if (mode === "redact" || over89) {
      out.month_of_birth = null;
      pushOmopFinding(findings, sourceText, {
        ruleId: "hipaa-dob",
        ruleName: "OMOP Month of Birth",
        category: "DOB",
        severity: "high",
        regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
        rawValue: origMonth,
        replacement: "null",
        fieldPath: `${rowPath}.month_of_birth`,
      });
    } else if (mode === "pseudonymize") {
      out.month_of_birth = null;
      pushOmopFinding(findings, sourceText, {
        ruleId: "hipaa-dob",
        ruleName: "OMOP Month of Birth",
        category: "DOB",
        severity: "high",
        regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
        rawValue: origMonth,
        replacement: "null",
        fieldPath: `${rowPath}.month_of_birth`,
      });
    } else {
      const shiftedMonth = ((((origMonth - 1 + Math.round(shiftDays / 30)) % 12) + 12) % 12) + 1;
      out.month_of_birth = shiftedMonth;
      pushOmopFinding(findings, sourceText, {
        ruleId: "hipaa-dob",
        ruleName: "OMOP Month of Birth",
        category: "DOB",
        severity: "high",
        regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
        rawValue: origMonth,
        replacement: String(shiftedMonth),
        fieldPath: `${rowPath}.month_of_birth`,
      });
    }
  }

  if (typeof out.day_of_birth === "number") {
    const origDay = out.day_of_birth;
    if (mode === "redact" || mode === "pseudonymize" || over89) {
      out.day_of_birth = null;
      pushOmopFinding(findings, sourceText, {
        ruleId: "hipaa-dob",
        ruleName: "OMOP Day of Birth",
        category: "DOB",
        severity: "high",
        regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
        rawValue: origDay,
        replacement: "null",
        fieldPath: `${rowPath}.day_of_birth`,
      });
    } else {
      const shiftedDay = ((((origDay - 1 + shiftDays) % 28) + 28) % 28) + 1;
      out.day_of_birth = shiftedDay;
      pushOmopFinding(findings, sourceText, {
        ruleId: "hipaa-dob",
        ruleName: "OMOP Day of Birth",
        category: "DOB",
        severity: "high",
        regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
        rawValue: origDay,
        replacement: String(shiftedDay),
        fieldPath: `${rowPath}.day_of_birth`,
      });
    }
  }

  if (typeof out.birth_datetime === "string") {
    const rawBirth = out.birth_datetime.trim();
    if (
      rawBirth &&
      rawBirth !== "1900-01-01" &&
      !isYearOnlyDate(rawBirth) &&
      !isAlreadyRedactedToken(rawBirth)
    ) {
      const replacement = transformIsoDateOrDatetime(
        rawBirth,
        mode,
        shiftDays,
        referenceYear,
        capAgeOver89,
        true,
        vault,
      );
      out.birth_datetime = replacement;
      pushOmopFinding(findings, sourceText, {
        ruleId: "hipaa-dob",
        ruleName: "OMOP Birth Datetime",
        category: "DOB",
        severity: "high",
        regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
        rawValue: rawBirth,
        replacement,
        fieldPath: `${rowPath}.birth_datetime`,
      });
    }
  }

  // Handle clinical dates and datetimes
  for (const dateField of CLINICAL_DATE_FIELDS) {
    const rawVal = out[dateField];
    if (typeof rawVal !== "string") continue;
    const trimmed = rawVal.trim();
    if (!trimmed || isAlreadyRedactedToken(trimmed) || isYearOnlyDate(trimmed)) {
      continue;
    }
    const replacement = transformIsoDateOrDatetime(
      trimmed,
      mode,
      shiftDays,
      referenceYear,
      capAgeOver89,
      false,
      vault,
    );
    out[dateField] = replacement;
    pushOmopFinding(findings, sourceText, {
      ruleId: "omop-clinical-date",
      ruleName: `OMOP Date (${dateField})`,
      category: "DATE",
      severity: "medium",
      regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
      rawValue: trimmed,
      replacement,
      fieldPath: `${rowPath}.${dateField}`,
    });
  }

  // Handle direct string PHI fields (source values, practitioner, location)
  for (const [field, spec] of Object.entries(STRING_PHI_FIELD_SPEC)) {
    const rawVal = out[field];
    if (typeof rawVal !== "string") continue;
    const trimmed = rawVal.trim();
    if (isAlreadyRedactedToken(trimmed)) continue;
    const replacement =
      mode === "redact"
        ? `[REDACTED_${spec.category}]`
        : vault.getToken(spec.category, trimmed, mode);
    out[field] = replacement;
    pushOmopFinding(findings, sourceText, {
      ...spec,
      rawValue: trimmed,
      replacement,
      fieldPath: `${rowPath}.${field}`,
    });
  }

  // Handle ZIP column with Safe Harbor 3-digit prefix generalization
  if (typeof out.zip === "string" && !isGeneralizedHipaaZip(out.zip)) {
    const origZip = out.zip.trim();
    const replacement = mode === "redact" ? "[REDACTED_ZIP]" : generalizeHipaaZip(origZip);
    out.zip = replacement;
    pushOmopFinding(findings, sourceText, {
      ruleId: "omop-location-zip",
      ruleName: "OMOP Location Postal Code",
      category: "ZIP_POSTAL",
      severity: "high",
      regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
      rawValue: origZip,
      replacement,
      fieldPath: `${rowPath}.zip`,
    });
  }

  // Handle free-text clinical notes inside NOTE / VALUE_AS_STRING
  for (const textField of ["note_title", "note_text", "value_as_string"]) {
    const rawVal = out[textField];
    if (typeof rawVal !== "string") continue;
    if (isAlreadyRedactedToken(rawVal)) continue;
    const scanned = scanAndDeidentifyText(
      rawVal,
      {
        profile,
        mode,
        vault,
        shiftDays,
        referenceYear,
        capAgeOver89,
      },
      `${rowPath}.${textField}`,
    );
    out[textField] = scanned.output;
    findings.push(...scanned.findings);
  }

  return out;
}

/**
 * Checks whether input is an OHDSI OMOP CDM v5.4 JSON object, table array, or JSONL stream.
 */
export function isOmopCdm(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed || (!trimmed.startsWith("{") && !trimmed.startsWith("["))) {
    return false;
  }

  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.length > 0 && parsed.every((item) => isOmopRowObject(item));
    }
    if (isPlainRecord(parsed)) {
      if (typeof parsed.resourceType === "string") {
        return false;
      }
      if (isOmopRowObject(parsed)) {
        return true;
      }
      const entries = Object.entries(parsed);
      const tableEntries = entries.filter(([k, v]) => OMOP_TABLE_KEYS.has(k) && Array.isArray(v));
      if (tableEntries.length > 0) {
        return tableEntries.some(
          ([, rows]) =>
            (rows as unknown[]).length === 0 || (rows as unknown[]).some((r) => isOmopRowObject(r)),
        );
      }
    }
    return false;
  } catch {
    const lines = trimmed
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    if (lines.length < 2) {
      return false;
    }
    for (const line of lines) {
      if (!line.startsWith("{")) return false;
      try {
        const parsedLine = JSON.parse(line) as unknown;
        if (!isOmopRowObject(parsedLine)) return false;
      } catch {
        return false;
      }
    }
    return true;
  }
}

/**
 * De-identifies OHDSI OMOP CDM v5.4 JSON tables or JSONL records while keeping concept IDs,
 * numeric measurement endpoints, and per-person clinical intervals intact.
 */
export function processOmopCdm(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: OmopProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const trimmed = input.trim();
  if (!trimmed) {
    return { output: input, findings: [] };
  }

  const findings: PhiFinding[] = [];

  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (Array.isArray(parsed)) {
      const transformed = parsed.map((item, idx) =>
        isPlainRecord(item)
          ? transformOmopRow(
              item,
              `[${idx}]`,
              input,
              profile,
              mode,
              secret,
              vault,
              findings,
              options,
            )
          : item,
      );
      return { output: JSON.stringify(transformed, null, 2), findings };
    }

    if (isPlainRecord(parsed)) {
      if (isOmopRowObject(parsed)) {
        const transformed = transformOmopRow(
          parsed,
          "$",
          input,
          profile,
          mode,
          secret,
          vault,
          findings,
          options,
        );
        return { output: JSON.stringify(transformed, null, 2), findings };
      }

      const cloned: Record<string, unknown> = { ...parsed };
      for (const [tableName, tableVal] of Object.entries(parsed)) {
        if (!OMOP_TABLE_KEYS.has(tableName) || !Array.isArray(tableVal)) {
          continue;
        }
        cloned[tableName] = tableVal.map((row, idx) =>
          isPlainRecord(row)
            ? transformOmopRow(
                row,
                `${tableName}[${idx}]`,
                input,
                profile,
                mode,
                secret,
                vault,
                findings,
                options,
              )
            : row,
        );
      }
      return { output: JSON.stringify(cloned, null, 2), findings };
    }
  } catch {
    const rawLines = input.split(/\r?\n/);
    const outLines: string[] = [];
    for (let i = 0; i < rawLines.length; i++) {
      const rawLine = rawLines[i] ?? "";
      const lineTrimmed = rawLine.trim();
      if (!lineTrimmed) {
        if (i < rawLines.length - 1) outLines.push("");
        continue;
      }
      const parsedLine = JSON.parse(lineTrimmed) as unknown;
      if (!isPlainRecord(parsedLine)) {
        outLines.push(rawLine);
        continue;
      }
      const transformed = transformOmopRow(
        parsedLine,
        `line[${i + 1}]`,
        lineTrimmed,
        profile,
        mode,
        secret,
        vault,
        findings,
        options,
      );
      outLines.push(JSON.stringify(transformed));
    }
    return { output: outLines.join("\n"), findings };
  }

  return { output: input, findings };
}
