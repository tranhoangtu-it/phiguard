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

export interface DatasetJsonProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface DatasetColumnMeta {
  index: number;
  name: string;
  label: string;
  dataType: string;
  role:
    | "subject-id"
    | "site-id"
    | "device-id"
    | "person-name"
    | "contact-email"
    | "contact-phone"
    | "address"
    | "postal"
    | "birth-date"
    | "clinical-date"
    | "age"
    | "free-text"
    | "clinical-value";
}

interface DatasetJsonContext {
  sourceText: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  secret: string;
  defaultShiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  vault: TokenVault;
  findings: PhiFinding[];
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isAlreadyRedactedValue(value: string): boolean {
  const trimmed = value.trim();
  return !trimmed || /^\[[A-Z0-9_]+\](?:\.[A-Za-z0-9.]+)?$/.test(trimmed);
}

function isRedactedDateValue(value: string): boolean {
  const trimmed = value.trim();
  return (
    isAlreadyRedactedValue(trimmed) ||
    /^\d{4}$/.test(trimmed) ||
    /^1900-01-01(?:T00:00:00Z)?$/.test(trimmed)
  );
}

function locateJsonTokenOffset(
  sourceText: string,
  rawValue: string,
): { start: number; end: number } {
  const quoted = JSON.stringify(rawValue);
  const qIdx = sourceText.indexOf(quoted);
  if (qIdx !== -1) {
    return { start: qIdx, end: qIdx + quoted.length };
  }
  const rawIdx = sourceText.indexOf(rawValue);
  if (rawIdx !== -1) {
    return { start: rawIdx, end: rawIdx + rawValue.length };
  }
  return { start: 0, end: 0 };
}

function pushFinding(
  ctx: DatasetJsonContext,
  opts: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    rawValue: string;
    replacement: string;
    fieldPath: string;
  },
): void {
  const { start, end } = locateJsonTokenOffset(ctx.sourceText, opts.rawValue);
  const { line, column } = getLineAndColumn(ctx.sourceText, start);
  ctx.findings.push({
    ruleId: opts.ruleId,
    ruleName: opts.ruleName,
    category: opts.category,
    severity: opts.severity,
    regulationRef: "HIPAA §164.514(b)(2) · CDISC Dataset-JSON v1.1",
    line,
    column,
    start,
    end,
    maskedValue: maskPhiValue(opts.rawValue),
    replacement: opts.replacement,
    fieldPath: opts.fieldPath,
  });
}

function classifyColumn(rawCol: unknown, index: number): DatasetColumnMeta {
  const col = isPlainRecord(rawCol) ? rawCol : {};
  const rawName =
    typeof col.name === "string"
      ? col.name
      : typeof col.itemOID === "string"
        ? (col.itemOID.split(".").pop() ?? "")
        : `COL_${index}`;
  const name = rawName.trim().toUpperCase();
  const label = typeof col.label === "string" ? col.label.trim().toUpperCase() : "";
  const dataType = typeof col.dataType === "string" ? col.dataType.trim().toLowerCase() : "";

  if (
    name === "USUBJID" ||
    name === "SUBJID" ||
    name === "PATIENT_ID" ||
    name === "PATID" ||
    name === "MRN"
  ) {
    return { index, name, label, dataType, role: "subject-id" };
  }
  if (name === "SITEID" || name === "INVID") {
    return { index, name, label, dataType, role: "site-id" };
  }
  if (name === "SPDEVID" || name === "DEVID") {
    return { index, name, label, dataType, role: "device-id" };
  }
  if (
    name === "INVNAM" ||
    name === "PATNAME" ||
    name === "SUBJNAME" ||
    name === "FNAME" ||
    name === "LNAME"
  ) {
    return { index, name, label, dataType, role: "person-name" };
  }
  if (name.includes("EMAIL")) {
    return { index, name, label, dataType, role: "contact-email" };
  }
  if (name.includes("PHONE") || name === "TEL") {
    return { index, name, label, dataType, role: "contact-phone" };
  }
  if (name === "ZIP" || name === "POSTAL" || name === "POSTCODE" || name.includes("ZIPCD")) {
    return { index, name, label, dataType, role: "postal" };
  }
  if (name.includes("ADDR") || name === "STREET" || name === "CITY") {
    return { index, name, label, dataType, role: "address" };
  }
  if (
    name === "BRTHDTC" ||
    name === "BRTHDT" ||
    name === "DOB" ||
    label.includes("BIRTH DATE") ||
    label.includes("DATE OF BIRTH")
  ) {
    return { index, name, label, dataType, role: "birth-date" };
  }
  if (
    name.endsWith("DTC") ||
    name.endsWith("DT") ||
    dataType === "date" ||
    dataType === "datetime" ||
    dataType === "partialdate" ||
    dataType === "partialdatetime"
  ) {
    return { index, name, label, dataType, role: "clinical-date" };
  }
  if (name === "AGE" && (dataType === "integer" || dataType === "float" || dataType === "")) {
    return { index, name, label, dataType, role: "age" };
  }
  if (
    name === "COVAL" ||
    name === "QVAL" ||
    name === "AETERM" ||
    name === "AEMODIFY" ||
    name === "CMTRT" ||
    name === "COMTXT" ||
    name === "NARRATIVE"
  ) {
    return { index, name, label, dataType, role: "free-text" };
  }
  return { index, name, label, dataType, role: "clinical-value" };
}

function transformTokenCell(
  value: unknown,
  fieldPath: string,
  category: PhiCategory,
  ruleId: string,
  ruleName: string,
  ctx: DatasetJsonContext,
): unknown {
  if (typeof value !== "string" || isAlreadyRedactedValue(value)) {
    return value;
  }
  const replacement = ctx.vault.getToken(category, value.trim(), ctx.mode);
  pushFinding(ctx, {
    ruleId,
    ruleName,
    category,
    severity: category === "MRN" || category === "SSN" ? "critical" : "high",
    rawValue: value,
    replacement,
    fieldPath,
  });
  return replacement;
}

function transformDateCell(
  value: unknown,
  fieldPath: string,
  isBirthDate: boolean,
  rowShiftDays: number,
  ctx: DatasetJsonContext,
): unknown {
  if (typeof value !== "string" || isRedactedDateValue(value)) {
    return value;
  }
  const trimmed = value.trim();
  const match = trimmed.match(/^(\d{4}-\d{2}-\d{2})(.*)$/);
  const partialYm = trimmed.match(/^(\d{4})-(\d{2})$/);
  const ruleId = isBirthDate ? "dataset-json-birth-date" : "dataset-json-clinical-date";
  const ruleName = isBirthDate ? "Dataset-JSON Birth Date" : "Dataset-JSON Clinical Date";
  const category: PhiCategory = isBirthDate ? "DOB" : "DATE";

  let replacement: string;
  if (match) {
    const datePart = match[1] ?? "";
    const suffix = match[2] ?? "";
    if (ctx.mode === "pseudonymize") {
      replacement = ctx.vault.getToken(category, trimmed, ctx.mode);
    } else if (ctx.mode === "redact") {
      const year = Number(datePart.slice(0, 4));
      if (
        isBirthDate &&
        ctx.capAgeOver89 &&
        Number.isFinite(year) &&
        ctx.referenceYear - year > 89
      ) {
        replacement = "1900-01-01";
      } else {
        replacement = datePart.slice(0, 4);
      }
    } else {
      const shifted = shiftIsoDate(
        datePart,
        {
          shiftDays: rowShiftDays,
          referenceYear: ctx.referenceYear,
          capAgeOver89: ctx.capAgeOver89,
        },
        isBirthDate,
      );
      if (isBirthDate && (shifted === "1900" || shifted === "1900-01-01")) {
        replacement = "1900-01-01";
      } else {
        replacement = `${shifted}${suffix}`;
      }
    }
  } else if (partialYm) {
    const year = Number(partialYm[1]);
    if (ctx.mode === "pseudonymize") {
      replacement = ctx.vault.getToken(category, trimmed, ctx.mode);
    } else if (
      isBirthDate &&
      ctx.capAgeOver89 &&
      Number.isFinite(year) &&
      ctx.referenceYear - year > 89
    ) {
      replacement = "1900";
    } else {
      replacement = String(year);
    }
  } else {
    return value;
  }

  pushFinding(ctx, {
    ruleId,
    ruleName,
    category,
    severity: isBirthDate ? "critical" : "medium",
    rawValue: trimmed,
    replacement,
    fieldPath,
  });
  return replacement;
}

function transformFreeTextCell(
  value: unknown,
  fieldPath: string,
  ctx: DatasetJsonContext,
): unknown {
  if (typeof value !== "string" || isAlreadyRedactedValue(value)) {
    return value;
  }
  const res = scanAndDeidentifyText(value, {
    profile: ctx.profile,
    mode: ctx.mode,
    vault: ctx.vault,
    shiftDays: ctx.defaultShiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  });
  if (res.findings.length === 0) {
    return value;
  }
  const { start, end } = locateJsonTokenOffset(ctx.sourceText, value);
  const { line, column } = getLineAndColumn(ctx.sourceText, start);
  for (const finding of res.findings) {
    ctx.findings.push({
      ...finding,
      line,
      column,
      start,
      end,
      fieldPath,
    });
  }
  return res.output;
}

function scrubTableRows(
  rawColumns: unknown[],
  rawRows: unknown[],
  rowBasePath: string,
  ctx: DatasetJsonContext,
): unknown[] {
  const metas = rawColumns.map((col, idx) => classifyColumn(col, idx));
  const subjColIdx = metas.findIndex((m) => m.name === "USUBJID" || m.name === "SUBJID");

  return rawRows.map((rawRow, rIdx) => {
    if (!Array.isArray(rawRow)) {
      return rawRow;
    }
    const subjRaw =
      subjColIdx !== -1 && typeof rawRow[subjColIdx] === "string"
        ? (rawRow[subjColIdx] as string).trim()
        : "";
    const rowShiftDays =
      subjRaw && !isAlreadyRedactedValue(subjRaw)
        ? deriveShiftDays(ctx.secret, subjRaw)
        : ctx.defaultShiftDays;
    if (ctx.mode === "date-shift") {
      ctx.vault.recordDateShift(subjRaw || `row-${rIdx}`, rowShiftDays);
    }

    return rawRow.map((cell, cIdx) => {
      const meta = metas[cIdx];
      if (!meta || cell === null || cell === undefined) {
        return cell;
      }
      const fieldPath = `${rowBasePath}[${rIdx}][${cIdx}](${meta.name})`;
      switch (meta.role) {
        case "subject-id":
          return transformTokenCell(
            cell,
            fieldPath,
            "MRN",
            "dataset-json-subject-id",
            "Dataset-JSON Subject Identifier",
            ctx,
          );
        case "site-id":
          return transformTokenCell(
            cell,
            fieldPath,
            "ACCOUNT",
            "dataset-json-site-id",
            "Dataset-JSON Study Site Identifier",
            ctx,
          );
        case "device-id":
          return transformTokenCell(
            cell,
            fieldPath,
            "VEHICLE_DEVICE",
            "dataset-json-device-id",
            "Dataset-JSON Device Identifier",
            ctx,
          );
        case "person-name":
          return transformTokenCell(
            cell,
            fieldPath,
            meta.name === "INVNAM" ? "PRACTITIONER_NAME" : "PATIENT_NAME",
            "dataset-json-person-name",
            "Dataset-JSON Person Name",
            ctx,
          );
        case "contact-email":
          return transformTokenCell(
            cell,
            fieldPath,
            "EMAIL",
            "dataset-json-email",
            "Dataset-JSON Email Address",
            ctx,
          );
        case "contact-phone":
          return transformTokenCell(
            cell,
            fieldPath,
            "PHONE",
            "dataset-json-phone",
            "Dataset-JSON Phone Number",
            ctx,
          );
        case "address":
          return transformTokenCell(
            cell,
            fieldPath,
            "ADDRESS",
            "dataset-json-address",
            "Dataset-JSON Street/City Address",
            ctx,
          );
        case "postal":
          return transformTokenCell(
            cell,
            fieldPath,
            "ZIP_POSTAL",
            "dataset-json-postal",
            "Dataset-JSON Postal Code",
            ctx,
          );
        case "birth-date":
          return transformDateCell(cell, fieldPath, true, rowShiftDays, ctx);
        case "clinical-date":
          return transformDateCell(cell, fieldPath, false, rowShiftDays, ctx);
        case "age": {
          const numAge = typeof cell === "number" ? cell : Number(cell);
          if (ctx.capAgeOver89 && Number.isFinite(numAge) && numAge > 89) {
            const replacement = typeof cell === "number" ? 90 : "90";
            pushFinding(ctx, {
              ruleId: "dataset-json-age-over-89",
              ruleName: "Dataset-JSON Age > 89 Safe Harbor Cap",
              category: "DOB",
              severity: "high",
              rawValue: String(cell),
              replacement: "90",
              fieldPath,
            });
            return replacement;
          }
          return cell;
        }
        case "free-text":
        case "clinical-value":
          return transformFreeTextCell(cell, fieldPath, ctx);
      }
    });
  });
}

function scrubHeaderMetadata(
  record: Record<string, unknown>,
  basePath: string,
  ctx: DatasetJsonContext,
): void {
  if (typeof record.originator === "string" && record.originator.trim()) {
    record.originator = transformTokenCell(
      record.originator,
      `${basePath}.originator`,
      "FACILITY_NAME",
      "dataset-json-originator",
      "Dataset-JSON Originator Organization",
      ctx,
    );
  }
  if (typeof record.datasetJSONCreationDateTime === "string") {
    record.datasetJSONCreationDateTime = transformDateCell(
      record.datasetJSONCreationDateTime,
      `${basePath}.datasetJSONCreationDateTime`,
      false,
      ctx.defaultShiftDays,
      ctx,
    );
  }
  if (typeof record.dbLastModifiedDateTime === "string") {
    record.dbLastModifiedDateTime = transformDateCell(
      record.dbLastModifiedDateTime,
      `${basePath}.dbLastModifiedDateTime`,
      false,
      ctx.defaultShiftDays,
      ctx,
    );
  }
}

function isDatasetJsonRecord(value: unknown): value is Record<string, unknown> {
  if (!isPlainRecord(value)) return false;
  if (typeof value.resourceType === "string" || typeof value._type === "string") return false;
  if (
    typeof value.datasetJSONVersion === "string" &&
    Array.isArray(value.columns) &&
    Array.isArray(value.rows)
  ) {
    return true;
  }
  const domainData = isPlainRecord(value.clinicalData)
    ? value.clinicalData
    : isPlainRecord(value.referenceData)
      ? value.referenceData
      : undefined;
  if (domainData && isPlainRecord(domainData.itemGroupData)) {
    return true;
  }
  return false;
}

/**
 * Detects CDISC Dataset-JSON v1.1 (tabular `columns` + `rows`) and v1.0 (`clinicalData.itemGroupData`) payloads.
 */
export function isDatasetJson(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed || !trimmed.startsWith("{")) {
    return false;
  }
  try {
    return isDatasetJsonRecord(JSON.parse(trimmed));
  } catch {
    return false;
  }
}

/**
 * De-identifies CDISC Dataset-JSON v1.1 / v1.0 clinical trial datasets while preserving SDTM/ADaM
 * column metadata, MedDRA/severity controlled terminology, quantitative endpoints, and per-subject intervals.
 */
export function processDatasetJson(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: DatasetJsonProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const trimmed = input.trim();
  if (!trimmed) {
    return { output: input, findings: [] };
  }

  const parsed = JSON.parse(trimmed) as unknown;
  if (!isPlainRecord(parsed)) {
    return { output: input, findings: [] };
  }

  const findings: PhiFinding[] = [];
  const defaultShiftDays =
    options.shiftDays ?? deriveShiftDays(secret, options.subjectId ?? "dataset-json");
  const ctx: DatasetJsonContext = {
    sourceText: input,
    profile,
    mode,
    secret,
    defaultShiftDays,
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? (profile === "hipaa" || profile === "all"),
    vault,
    findings,
  };

  const out: Record<string, unknown> = { ...parsed };
  scrubHeaderMetadata(out, "$", ctx);

  // Dataset-JSON v1.1 tabular payload
  if (Array.isArray(out.columns) && Array.isArray(out.rows)) {
    out.rows = scrubTableRows(out.columns, out.rows, "$.rows", ctx);
  }

  // Dataset-JSON v1.0 nested clinicalData / referenceData itemGroupData
  for (const sectionKey of ["clinicalData", "referenceData"] as const) {
    const sectionVal = out[sectionKey];
    if (!isPlainRecord(sectionVal) || !isPlainRecord(sectionVal.itemGroupData)) {
      continue;
    }
    const nextItemGroups: Record<string, unknown> = {};
    for (const [groupOid, rawGroup] of Object.entries(sectionVal.itemGroupData)) {
      if (
        isPlainRecord(rawGroup) &&
        Array.isArray(rawGroup.items) &&
        Array.isArray(rawGroup.itemData)
      ) {
        nextItemGroups[groupOid] = {
          ...rawGroup,
          itemData: scrubTableRows(
            rawGroup.items,
            rawGroup.itemData,
            `$.${sectionKey}.itemGroupData.${groupOid}.itemData`,
            ctx,
          ),
        };
      } else {
        nextItemGroups[groupOid] = rawGroup;
      }
    }
    out[sectionKey] = {
      ...sectionVal,
      itemGroupData: nextItemGroups,
    };
  }

  return {
    output: JSON.stringify(out, null, 2),
    findings,
  };
}

export const SAMPLE_DATASET_JSON = JSON.stringify(
  {
    datasetJSONCreationDateTime: "2026-04-12T09:15:00Z",
    datasetJSONVersion: "1.1.0",
    originator: "Metro Clinical Research Center",
    studyOID: "STD.ONCO-2026-01",
    metaDataVersionOID: "MDV.SDTM.3.4",
    itemGroupOID: "IG.AE",
    name: "AE",
    label: "Adverse Events",
    records: 2,
    columns: [
      { itemOID: "IT.STUDYID", name: "STUDYID", label: "Study Identifier", dataType: "string" },
      { itemOID: "IT.DOMAIN", name: "DOMAIN", label: "Domain Abbreviation", dataType: "string" },
      {
        itemOID: "IT.USUBJID",
        name: "USUBJID",
        label: "Unique Subject Identifier",
        dataType: "string",
      },
      { itemOID: "IT.SITEID", name: "SITEID", label: "Study Site Identifier", dataType: "string" },
      { itemOID: "IT.INVNAM", name: "INVNAM", label: "Investigator Name", dataType: "string" },
      { itemOID: "IT.BRTHDTC", name: "BRTHDTC", label: "Date/Time of Birth", dataType: "date" },
      { itemOID: "IT.AGE", name: "AGE", label: "Age", dataType: "integer" },
      {
        itemOID: "IT.AETERM",
        name: "AETERM",
        label: "Reported Term for the Adverse Event",
        dataType: "string",
      },
      {
        itemOID: "IT.AEDECOD",
        name: "AEDECOD",
        label: "Dictionary-Derived Term",
        dataType: "string",
      },
      { itemOID: "IT.AESEV", name: "AESEV", label: "Severity/Intensity", dataType: "string" },
      {
        itemOID: "IT.AESTDTC",
        name: "AESTDTC",
        label: "Start Date/Time of Adverse Event",
        dataType: "date",
      },
      {
        itemOID: "IT.AEENDTC",
        name: "AEENDTC",
        label: "End Date/Time of Adverse Event",
        dataType: "date",
      },
      { itemOID: "IT.COVAL", name: "COVAL", label: "Comment", dataType: "string" },
    ],
    rows: [
      [
        "ONCO-2026-01",
        "AE",
        "SUBJ-2026-0419",
        "SITE-VN-01",
        "Dr. Nguyen Van Minh",
        "1932-05-14",
        93,
        "Transient Headache",
        "Headache",
        "MILD",
        "2026-03-01",
        "2026-03-05",
        "Follow-up scheduled with minhnv@hospital.example.org / SSN 123-45-6789.",
      ],
      [
        "ONCO-2026-01",
        "AE",
        "SUBJ-2026-0419",
        "SITE-VN-01",
        "Dr. Nguyen Van Minh",
        "1932-05-14",
        93,
        "Mild Fatigue",
        "Fatigue",
        "MILD",
        "2026-03-10",
        "2026-03-12",
        "Resolved without sequelae; vitals stable.",
      ],
    ],
  },
  null,
  2,
);
