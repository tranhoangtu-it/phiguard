import { generalizeHipaaZip } from "./checksums.js";
import { deriveShiftDays, shiftDmyDate, shiftIsoDate } from "./date-shift.js";
import { maskPhiValue, scanAndDeidentifyText } from "./detectors.js";
import type { DeidentifyMode, JurisdictionProfile, PhiCategory, PhiFinding } from "./types.js";
import type { TokenVault } from "./vault.js";

interface CsvColumnSpec {
  category: PhiCategory;
  ruleId: string;
  ruleName: string;
  severity: PhiFinding["severity"];
  regulationRef: string;
  isDate?: boolean;
  isBirthDate?: boolean;
  isZip?: boolean;
  isFreeText?: boolean;
}

const COLUMN_SPECS: Record<string, CsvColumnSpec> = {
  patient_name: {
    category: "PATIENT_NAME",
    ruleId: "csv-patient-name",
    ruleName: "CSV Patient Name Column",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  full_name: {
    category: "PATIENT_NAME",
    ruleId: "csv-full-name",
    ruleName: "CSV Full Name Column",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  name: {
    category: "PATIENT_NAME",
    ruleId: "csv-name",
    ruleName: "CSV Name Column",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  ho_ten: {
    category: "PATIENT_NAME",
    ruleId: "csv-ho-ten",
    ruleName: "VN XML/CSV Patient Ho Ten Column",
    severity: "critical",
    regulationRef: "VN MOH QĐ 4750/QĐ-BYT & Decree 13/2023",
  },
  practitioner_name: {
    category: "PRACTITIONER_NAME",
    ruleId: "csv-practitioner-name",
    ruleName: "CSV Practitioner Name Column",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  provider_name: {
    category: "PRACTITIONER_NAME",
    ruleId: "csv-provider-name",
    ruleName: "CSV Provider Name Column",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  dob: {
    category: "DOB",
    ruleId: "csv-dob",
    ruleName: "CSV Date of Birth Column",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
    isDate: true,
    isBirthDate: true,
  },
  birth_date: {
    category: "DOB",
    ruleId: "csv-birth-date",
    ruleName: "CSV Birth Date Column",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
    isDate: true,
    isBirthDate: true,
  },
  date_of_birth: {
    category: "DOB",
    ruleId: "csv-date-of-birth",
    ruleName: "CSV Date of Birth Column",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
    isDate: true,
    isBirthDate: true,
  },
  ngay_sinh: {
    category: "DOB",
    ruleId: "csv-ngay-sinh",
    ruleName: "VN CSV Ngay Sinh Column",
    severity: "high",
    regulationRef: "VN MOH QĐ 4750/QĐ-BYT & 45 CFR §164.514(b)(2)(i)(C)",
    isDate: true,
    isBirthDate: true,
  },
  mrn: {
    category: "MRN",
    ruleId: "csv-mrn",
    ruleName: "CSV MRN Column",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
  },
  patient_id: {
    category: "MRN",
    ruleId: "csv-patient-id",
    ruleName: "CSV Patient ID Column",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
  },
  ma_bn: {
    category: "MRN",
    ruleId: "csv-ma-bn",
    ruleName: "VN CSV Ma Benh Nhan Column",
    severity: "critical",
    regulationRef: "VN MOH QĐ 4750/QĐ-BYT & HIPAA MRN",
  },
  ssn: {
    category: "SSN",
    ruleId: "csv-ssn",
    ruleName: "CSV SSN Column",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(G)",
  },
  cccd: {
    category: "CCCD",
    ruleId: "csv-cccd",
    ruleName: "VN CSV CCCD Column",
    severity: "critical",
    regulationRef: "VN Decree 13/2023 & QĐ 4750/QĐ-BYT",
  },
  so_cccd: {
    category: "CCCD",
    ruleId: "csv-so-cccd",
    ruleName: "VN CSV So CCCD Column",
    severity: "critical",
    regulationRef: "VN Decree 13/2023 & QĐ 4750/QĐ-BYT",
  },
  bhyt: {
    category: "BHYT",
    ruleId: "csv-bhyt",
    ruleName: "VN CSV BHYT Card Column",
    severity: "critical",
    regulationRef: "VN MOH QĐ 4750/QĐ-BYT",
  },
  ma_the_bhyt: {
    category: "BHYT",
    ruleId: "csv-ma-the-bhyt",
    ruleName: "VN CSV Ma The BHYT Column",
    severity: "critical",
    regulationRef: "VN MOH QĐ 4750/QĐ-BYT",
  },
  my_number: {
    category: "MYNUMBER",
    ruleId: "csv-my-number",
    ruleName: "Japan My Number Column",
    severity: "critical",
    regulationRef: "Japan APPI Individual Number Act",
  },
  phone: {
    category: "PHONE",
    ruleId: "csv-phone",
    ruleName: "CSV Phone Column",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(D)",
  },
  sdt: {
    category: "PHONE",
    ruleId: "csv-sdt",
    ruleName: "VN CSV So Dien Thoai Column",
    severity: "high",
    regulationRef: "VN Decree 13/2023 & 45 CFR §164.514(b)(2)(i)(D)",
  },
  so_dien_thoai: {
    category: "PHONE",
    ruleId: "csv-so-dien-thoai",
    ruleName: "VN CSV So Dien Thoai Column",
    severity: "high",
    regulationRef: "VN Decree 13/2023 & 45 CFR §164.514(b)(2)(i)(D)",
  },
  email: {
    category: "EMAIL",
    ruleId: "csv-email",
    ruleName: "CSV Email Column",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(F)",
  },
  address: {
    category: "ADDRESS",
    ruleId: "csv-address",
    ruleName: "CSV Address Column",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  dia_chi: {
    category: "ADDRESS",
    ruleId: "csv-dia-chi",
    ruleName: "VN CSV Dia Chi Column",
    severity: "high",
    regulationRef: "VN Decree 13/2023 & 45 CFR §164.514(b)(2)(i)(B)",
  },
  zip: {
    category: "ZIP_POSTAL",
    ruleId: "csv-zip",
    ruleName: "CSV ZIP Code Column",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
    isZip: true,
  },
  postal_code: {
    category: "ZIP_POSTAL",
    ruleId: "csv-postal-code",
    ruleName: "CSV Postal Code Column",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
    isZip: true,
  },
  admission_date: {
    category: "DATE",
    ruleId: "csv-admission-date",
    ruleName: "CSV Admission Date Column",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
    isDate: true,
  },
  discharge_date: {
    category: "DATE",
    ruleId: "csv-discharge-date",
    ruleName: "CSV Discharge Date Column",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
    isDate: true,
  },
  visit_date: {
    category: "DATE",
    ruleId: "csv-visit-date",
    ruleName: "CSV Visit Date Column",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
    isDate: true,
  },
  clinical_note: {
    category: "PATIENT_NAME",
    ruleId: "csv-clinical-note",
    ruleName: "CSV Clinical Note Column",
    severity: "low",
    regulationRef: "45 CFR §164.514(b)(2)",
    isFreeText: true,
  },
  notes: {
    category: "PATIENT_NAME",
    ruleId: "csv-notes",
    ruleName: "CSV Notes Column",
    severity: "low",
    regulationRef: "45 CFR §164.514(b)(2)",
    isFreeText: true,
  },
  summary: {
    category: "PATIENT_NAME",
    ruleId: "csv-summary",
    ruleName: "CSV Summary Column",
    severity: "low",
    regulationRef: "45 CFR §164.514(b)(2)",
    isFreeText: true,
  },
  comments: {
    category: "PATIENT_NAME",
    ruleId: "csv-comments",
    ruleName: "CSV Comments Column",
    severity: "low",
    regulationRef: "45 CFR §164.514(b)(2)",
    isFreeText: true,
  },
  diagnosis_text: {
    category: "PATIENT_NAME",
    ruleId: "csv-diagnosis-text",
    ruleName: "CSV Diagnosis Text Column",
    severity: "low",
    regulationRef: "45 CFR §164.514(b)(2)",
    isFreeText: true,
  },
  chan_doan: {
    category: "PATIENT_NAME",
    ruleId: "csv-chan-doan",
    ruleName: "VN CSV Chan Doan Column",
    severity: "low",
    regulationRef: "VN MOH QĐ 4750/QĐ-BYT",
    isFreeText: true,
  },
};

const SUBJECT_ID_KEYS = new Set(["patient_id", "mrn", "ma_bn"]);

export function normalizeCsvHeader(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function detectDelimiter(input: string): "," | "\t" {
  const firstNewline = input.search(/\r?\n/);
  const headerLine = firstNewline === -1 ? input : input.slice(0, firstNewline);
  const tabCount = headerLine.split("\t").length - 1;
  const commaCount = headerLine.split(",").length - 1;
  return tabCount > 0 && tabCount >= commaCount ? "\t" : ",";
}

/**
 * Parses RFC 4180 CSV or TSV text into rows while keeping quoted commas, quotes, and embedded newlines intact.
 */
export function parseDelimitedRows(input: string, delimiter: "," | "\t" = ","): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i] ?? "";
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = "";
    } else if (ch === "\r") {
      if (input[i + 1] === "\n") {
        i += 1;
      }
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  return rows;
}

function serializeCsvCell(value: string, delimiter: "," | "\t"): string {
  if (
    value.includes(delimiter) ||
    value.includes('"') ||
    value.includes("\n") ||
    value.includes("\r")
  ) {
    return `"${value.replaceAll('"', '""')}"`;
  }
  return value;
}

export function serializeDelimitedRows(
  rows: string[][],
  delimiter: "," | "\t",
  lineEnding = "\n",
  trailingNewline = false,
): string {
  const rendered = rows
    .map((r) => r.map((cell) => serializeCsvCell(cell, delimiter)).join(delimiter))
    .join(lineEnding);
  return trailingNewline ? `${rendered}${lineEnding}` : rendered;
}

/**
 * Checks whether input looks like a clinical CSV/TSV dataset with at least two columns and one PHI/clinical header.
 */
export function isClinicalCsv(input: string): boolean {
  const trimmed = input.trimStart();
  if (
    !trimmed ||
    trimmed.startsWith("{") ||
    trimmed.startsWith("<") ||
    trimmed.startsWith("MSH|")
  ) {
    return false;
  }
  const hasSecondLine = /\r?\n\s*\S/.test(trimmed);
  if (!hasSecondLine) {
    return false;
  }
  const delimiter = detectDelimiter(trimmed);
  const rows = parseDelimitedRows(trimmed, delimiter);
  const header = rows[0];
  if (!header || header.length < 2 || rows.length < 2) {
    return false;
  }
  return header.some((col) => normalizeCsvHeader(col) in COLUMN_SPECS);
}

function isAlreadyRedactedCell(value: string): boolean {
  const trimmed = value.trim();
  return /^\[[A-Z0-9_]+\]$/.test(trimmed) || trimmed === "REDACTED" || trimmed === "[REDACTED]";
}

function transformCsvDateCell(
  raw: string,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
): string {
  const trimmed = raw.trim();
  if (mode !== "date-shift") {
    return "[REDACTED_DATE]";
  }
  if (/^\d{4}(?:[-/]\d{2}[-/]\d{2}(?:.*)?)?$/.test(trimmed)) {
    return shiftIsoDate(trimmed, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
  }
  if (/^\d{1,2}\/\d{1,2}\/\d{4}$/.test(trimmed)) {
    return shiftDmyDate(trimmed, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
  }
  return "[REDACTED_DATE]";
}

/**
 * De-identifies clinical CSV/TSV tables per header schema while keeping numeric clinical measurements intact
 * and maintaining consistent deterministic date-shift offsets per patient row ID.
 */
export function processClinicalCsv(
  csvText: string,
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
  const delimiter = detectDelimiter(csvText);
  const lineEnding = csvText.includes("\r\n") ? "\r\n" : "\n";
  const trailingNewline = csvText.endsWith("\n") || csvText.endsWith("\r");
  const rows = parseDelimitedRows(csvText, delimiter);
  if (rows.length === 0) {
    return { output: csvText, findings: [] };
  }

  const header = rows[0] ?? [];
  const normalizedHeaders = header.map((h) => normalizeCsvHeader(h));
  const findings: PhiFinding[] = [];
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;

  const outRows: string[][] = [header];

  for (let rIdx = 1; rIdx < rows.length; rIdx++) {
    const row = rows[rIdx] ?? [];
    // Skip trailing empty row caused by final newline if any
    if (row.length === 1 && row[0] === "" && rIdx === rows.length - 1) {
      continue;
    }

    let rowSubjectId = options.subjectId;
    for (let c = 0; c < normalizedHeaders.length; c++) {
      const norm = normalizedHeaders[c] ?? "";
      if (SUBJECT_ID_KEYS.has(norm)) {
        const val = row[c]?.trim() ?? "";
        if (val && !isAlreadyRedactedCell(val)) {
          rowSubjectId = val;
          break;
        }
      }
    }
    const effectiveSubject = rowSubjectId ?? `row-${rIdx}`;
    const rowShiftDays = options.shiftDays ?? deriveShiftDays(secret, effectiveSubject);
    if (mode === "date-shift") {
      vault.recordDateShift(effectiveSubject, rowShiftDays);
    }

    const nextRow = [...row];
    for (let cIdx = 0; cIdx < header.length; cIdx++) {
      const rawCell = row[cIdx] ?? "";
      const trimmed = rawCell.trim();
      if (!trimmed || isAlreadyRedactedCell(trimmed)) {
        continue;
      }

      const colName = header[cIdx]?.trim() || `col_${cIdx + 1}`;
      const normCol = normalizedHeaders[cIdx] ?? "";
      const spec = COLUMN_SPECS[normCol];
      if (!spec) {
        continue;
      }

      const fieldPath = `row[${rIdx}].${colName}`;
      if (spec.isFreeText) {
        const inner = scanAndDeidentifyText(
          rawCell,
          {
            profile,
            mode,
            vault,
            shiftDays: rowShiftDays,
            referenceYear,
            capAgeOver89,
          },
          fieldPath,
        );
        if (inner.findings.length > 0) {
          nextRow[cIdx] = inner.output;
          for (const f of inner.findings) {
            findings.push({
              ...f,
              line: rIdx + 1,
              column: cIdx + 1,
            });
          }
        }
        continue;
      }

      let replacement: string;
      if (spec.isDate) {
        replacement = transformCsvDateCell(
          trimmed,
          mode,
          rowShiftDays,
          referenceYear,
          capAgeOver89,
          Boolean(spec.isBirthDate),
        );
      } else if (spec.isZip && (mode === "redact" || mode === "date-shift")) {
        replacement = generalizeHipaaZip(trimmed);
      } else {
        replacement = vault.getToken(spec.category, trimmed, mode);
      }

      if (replacement !== rawCell) {
        nextRow[cIdx] = replacement;
        findings.push({
          ruleId: spec.ruleId,
          ruleName: spec.ruleName,
          category: spec.category,
          severity: spec.severity,
          regulationRef: spec.regulationRef,
          line: rIdx + 1,
          column: cIdx + 1,
          start: 0,
          end: trimmed.length,
          maskedValue: maskPhiValue(trimmed),
          replacement,
          fieldPath,
        });
      }
    }

    outRows.push(nextRow);
  }

  return {
    output: serializeDelimitedRows(outRows, delimiter, lineEnding, trailingNewline),
    findings,
  };
}
