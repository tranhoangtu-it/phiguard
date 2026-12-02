import { generalizeHipaaZip } from "./checksums.js";
import { deriveShiftDays, shiftCompactDate } from "./date-shift.js";
import { getLineAndColumn, maskPhiValue } from "./detectors.js";
import type {
  DeidentifyMode,
  JurisdictionProfile,
  PhiCategory,
  PhiFinding,
  Severity,
} from "./types.js";
import type { TokenVault } from "./vault.js";

interface X12Delimiters {
  elementSep: string;
  subElementSep: string;
  segmentTerminator: string;
}

interface X12SpanEdit {
  start: number;
  end: number;
  replacement: string;
  ruleId: string;
  ruleName: string;
  category: PhiCategory;
  severity: Severity;
  regulationRef: string;
  value: string;
  fieldPath: string;
}

interface ParsedSegment {
  id: string;
  rawElements: Array<{ value: string; start: number; end: number }>;
}

const PATIENT_NM1_ENTITY_CODES = new Set(["IL", "QC", "03", "70", "74", "QD"]);

const PRESERVED_X12_SEGMENTS = new Set([
  "ISA",
  "GS",
  "ST",
  "BHT",
  "BPR",
  "TRN",
  "SE",
  "GE",
  "IEA",
  "CLM",
  "HI",
  "SV1",
  "SV2",
  "SVC",
  "CLP",
  "CAS",
  "SBR",
  "OI",
  "AMT",
  "QTY",
  "LX",
  "PRV",
  "PLB",
  "LQ",
]);

const CLINICAL_DTP_QUALIFIERS = new Set([
  "050", // Received
  "096", // Discharge
  "102", // Issue
  "150", // Service Period Start
  "151", // Service Period End
  "232", // Claim Statement Period Start
  "233", // Claim Statement Period End
  "291", // Plan
  "304", // Latest Visit or Consultation
  "346", // Plan Begin
  "347", // Plan End
  "431", // Onset of Current Symptoms
  "434", // Statement
  "435", // Admission
  "454", // Initial Treatment
  "471", // Prescription
  "472", // Service
  "573", // Date Claim Paid
]);

const SENSITIVE_REF_QUALIFIERS: Record<
  string,
  { category: PhiCategory; severity: Severity; label: string }
> = {
  SY: { category: "SSN", severity: "critical", label: "SSN" },
  EA: { category: "MRN", severity: "critical", label: "Medical Record ID" },
  MRC: { category: "MRN", severity: "critical", label: "Medical Record Number" },
  "1W": { category: "ACCOUNT", severity: "high", label: "Member ID" },
  "0F": { category: "ACCOUNT", severity: "high", label: "Subscriber Number" },
  Y4: { category: "ACCOUNT", severity: "high", label: "Agency Claim Number" },
  IG: { category: "ACCOUNT", severity: "high", label: "Insurance Policy Number" },
};

const PHONE_PER_QUALIFIERS = new Set(["TE", "HP", "WP", "AP", "CP", "FX"]);

function detectX12Delimiters(input: string): X12Delimiters | undefined {
  const leadingWs = input.length - input.trimStart().length;
  const trimmed = input.slice(leadingWs);

  if (trimmed.startsWith("ISA") && trimmed.length >= 106) {
    const elementSep = trimmed[3];
    const subElementSep = trimmed[104];
    const segmentTerminator = trimmed[105];
    if (
      elementSep &&
      !/[A-Za-z0-9]/.test(elementSep) &&
      subElementSep &&
      segmentTerminator &&
      !/[A-Za-z0-9]/.test(segmentTerminator)
    ) {
      const isaFields = trimmed.slice(0, 105).split(elementSep);
      if (isaFields.length === 17) {
        return { elementSep, subElementSep, segmentTerminator };
      }
    }
  }

  const headMatch = trimmed.match(/^(?:ST|GS)\*[^~*\r\n]+~?/);
  if (
    headMatch &&
    (trimmed.includes("ST*837*") ||
      trimmed.includes("ST*835*") ||
      trimmed.includes("ST*270*") ||
      trimmed.includes("ST*271*") ||
      trimmed.includes("GS*HC*") ||
      trimmed.includes("GS*HP*") ||
      trimmed.includes("GS*HS*") ||
      trimmed.includes("GS*HB*"))
  ) {
    const sep = trimmed[2] ?? "*";
    const term = trimmed.includes("~") ? "~" : "\n";
    return { elementSep: sep, subElementSep: ":", segmentTerminator: term };
  }

  return undefined;
}

/**
 * Returns true if the input matches an ASC X12N 837/835/270/271 healthcare EDI interchange or transaction set.
 */
export function isX12Edi(input: string): boolean {
  const trimmed = input.trimStart();
  if (
    !trimmed ||
    trimmed.startsWith("MSH|") ||
    trimmed.startsWith("<") ||
    trimmed.startsWith("{")
  ) {
    return false;
  }
  const delimiters = detectX12Delimiters(input);
  if (!delimiters) return false;
  const escSep = escapeRegex(delimiters.elementSep);
  const stPattern = new RegExp(
    `(?:^|${escapeRegex(delimiters.segmentTerminator)}[\\r\\n\\s]*)ST${escSep}(837|835|270|271)${escSep}`,
  );
  return trimmed.startsWith("ISA") || stPattern.test(trimmed);
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function parseX12Segments(input: string, delimiters: X12Delimiters): ParsedSegment[] {
  const segments: ParsedSegment[] = [];
  const term = delimiters.segmentTerminator;
  const elemSep = delimiters.elementSep;

  let pos = 0;
  while (pos < input.length) {
    while (
      pos < input.length &&
      (input[pos] === "\r" || input[pos] === "\n" || input[pos] === " " || input[pos] === "\t")
    ) {
      pos += 1;
    }
    if (pos >= input.length) break;

    const termIdx = input.indexOf(term, pos);
    const segEnd = termIdx === -1 ? input.length : termIdx;
    if (segEnd > pos) {
      const elements: Array<{ value: string; start: number; end: number }> = [];
      let elStart = pos;
      for (let i = pos; i <= segEnd; i++) {
        if (i === segEnd || input[i] === elemSep) {
          elements.push({
            value: input.slice(elStart, i),
            start: elStart,
            end: i,
          });
          elStart = i + 1;
        }
      }
      const id = (elements[0]?.value ?? "").trim().toUpperCase();
      if (id) {
        segments.push({ id, rawElements: elements });
      }
    }

    pos = termIdx === -1 ? input.length : termIdx + term.length;
  }

  return segments;
}

function isPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  return (
    /^\[[A-Z0-9_]+\]$/.test(trimmed) ||
    /^\[[A-Z0-9_]+\]-\[[A-Z0-9_]+\]$/.test(trimmed) ||
    /^REDACTED/i.test(trimmed) ||
    /^X{2,}$/i.test(trimmed)
  );
}

function extractPrimarySubjectId(segments: ParsedSegment[]): string | undefined {
  for (const seg of segments) {
    if (seg.id !== "NM1") continue;
    const entity = (seg.rawElements[1]?.value ?? "").trim().toUpperCase();
    if (!PATIENT_NM1_ENTITY_CODES.has(entity)) continue;
    const idVal = (seg.rawElements[9]?.value ?? "").trim();
    if (idVal && !isPlaceholder(idVal)) return idVal;
    const last = (seg.rawElements[3]?.value ?? "").trim();
    const first = (seg.rawElements[4]?.value ?? "").trim();
    if (last || first) return `${last}:${first}`;
  }
  return undefined;
}

function classifyNm1Id(
  qualifier: string,
  value: string,
): { category: PhiCategory; severity: Severity } {
  const upperQual = qualifier.trim().toUpperCase();
  if (upperQual === "SY" || /^\d{3}-\d{2}-\d{4}$/.test(value)) {
    return { category: "SSN", severity: "critical" };
  }
  if (
    /^[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-[AC-HJKMNP-RT-Y]{2}\d{2}$/i.test(
      value,
    ) ||
    /^[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y]{2}\d{2}$/i.test(
      value,
    )
  ) {
    return { category: "MEDICARE_MBI", severity: "critical" };
  }
  if (upperQual === "MR" || upperQual === "EA") {
    return { category: "MRN", severity: "critical" };
  }
  return { category: "ACCOUNT", severity: "critical" };
}

function transformX12Date(
  raw: string,
  format: string,
  mode: DeidentifyMode,
  vault: TokenVault,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
): string | undefined {
  const clean = raw.trim();
  if (!clean || isPlaceholder(clean)) return undefined;

  if (format === "D8" && /^\d{8}$/.test(clean)) {
    if (isBirthDate && clean === "19000101" && mode === "date-shift") {
      return undefined;
    }
    if (mode === "date-shift") {
      const shifted = shiftCompactDate(
        clean,
        { shiftDays, referenceYear, capAgeOver89 },
        isBirthDate,
      );
      return shifted === clean ? undefined : shifted;
    }
    return vault.getToken(isBirthDate ? "DOB" : "DATE", clean, mode);
  }

  if (format === "RD8") {
    const rangeMatch = clean.match(/^(\d{8})-(\d{8})$/);
    if (rangeMatch?.[1] && rangeMatch[2]) {
      if (mode === "date-shift") {
        const d1 = shiftCompactDate(
          rangeMatch[1],
          { shiftDays, referenceYear, capAgeOver89 },
          false,
        );
        const d2 = shiftCompactDate(
          rangeMatch[2],
          { shiftDays, referenceYear, capAgeOver89 },
          false,
        );
        const combined = `${d1}-${d2}`;
        return combined === clean ? undefined : combined;
      }
      if (mode === "redact") {
        return "[REDACTED_DATE]";
      }
      return `${vault.getToken("DATE", rangeMatch[1], mode)}-${vault.getToken("DATE", rangeMatch[2], mode)}`;
    }
  }

  return undefined;
}

function addNonOverlappingSpan(spans: X12SpanEdit[], candidate: X12SpanEdit): void {
  if (candidate.start >= candidate.end) return;
  if (spans.some((s) => candidate.start < s.end && candidate.end > s.start)) return;
  spans.push(candidate);
}

/**
 * De-identifies ASC X12N 837 / 835 / 270 / 271 healthcare EDI claims and eligibility transactions
 * while keeping interchange envelopes (`ISA`/`GS`/`ST`/`SE`/`GE`/`IEA`) and clinical/billing codes (`CLM`, `HI`, `SV1`/`SV2`/`SVC`, `CLP`, `CAS`) intact.
 */
export function processX12Edi(
  input: string,
  _profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: {
    subjectId?: string;
    shiftDays?: number;
    referenceYear?: number;
    capAgeOver89?: boolean;
  } = {},
): { output: string; findings: PhiFinding[] } {
  const delimiters = detectX12Delimiters(input);
  if (!delimiters) {
    return { output: input, findings: [] };
  }

  const segments = parseX12Segments(input, delimiters);
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const subjectId = options.subjectId ?? extractPrimarySubjectId(segments) ?? "x12-default-subject";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectId);

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const spans: X12SpanEdit[] = [];
  let inPatientLoop = false;
  let currentEntityCode = "";

  for (const seg of segments) {
    const els = seg.rawElements;
    if (seg.id === "NM1") {
      const entity = (els[1]?.value ?? "").trim().toUpperCase();
      currentEntityCode = entity;
      inPatientLoop = PATIENT_NM1_ENTITY_CODES.has(entity);
      if (!inPatientLoop) continue;

      const entityType = (els[2]?.value ?? "").trim();
      const nameIndices = entityType === "2" ? [] : [3, 4, 5];
      for (const idx of nameIndices) {
        const el = els[idx];
        const rawVal = el?.value ?? "";
        const trimmed = rawVal.trim();
        if (!el || !trimmed || isPlaceholder(trimmed)) continue;
        const replacement = vault.getToken("PATIENT_NAME", trimmed, mode);
        if (replacement === trimmed) continue;
        addNonOverlappingSpan(spans, {
          start: el.start,
          end: el.end,
          replacement,
          ruleId: `x12-nm1-${entity.toLowerCase()}-name`,
          ruleName: `X12 NM1*${entity} Patient/Subscriber Name`,
          category: "PATIENT_NAME",
          severity: "critical",
          regulationRef: "45 CFR §164.514(b)(2)(i)(A) / HIPAA X12N",
          value: trimmed,
          fieldPath: `NM1[${entity}].NM1${String(idx).padStart(2, "0")}`,
        });
      }

      const idQual = els[8]?.value ?? "";
      const idEl = els[9];
      const idVal = (idEl?.value ?? "").trim();
      if (idEl && idVal && !isPlaceholder(idVal)) {
        const { category, severity } = classifyNm1Id(idQual, idVal);
        const replacement = vault.getToken(category, idVal, mode);
        if (replacement !== idVal) {
          addNonOverlappingSpan(spans, {
            start: idEl.start,
            end: idEl.end,
            replacement,
            ruleId: `x12-nm1-${entity.toLowerCase()}-id`,
            ruleName: `X12 NM1*${entity} Identifier`,
            category,
            severity,
            regulationRef: "45 CFR §164.514(b)(2)(i)(H)/(I)",
            value: idVal,
            fieldPath: `NM1[${entity}].NM109`,
          });
        }
      }
      continue;
    }

    if (PRESERVED_X12_SEGMENTS.has(seg.id)) {
      if (seg.id === "ST" || seg.id === "HL") {
        inPatientLoop = false;
      }
      continue;
    }

    if (seg.id === "N3" && inPatientLoop) {
      for (const idx of [1, 2]) {
        const el = els[idx];
        const trimmed = (el?.value ?? "").trim();
        if (!el || !trimmed || isPlaceholder(trimmed)) continue;
        const replacement = vault.getToken("ADDRESS", trimmed, mode);
        if (replacement === trimmed) continue;
        addNonOverlappingSpan(spans, {
          start: el.start,
          end: el.end,
          replacement,
          ruleId: "x12-n3-address",
          ruleName: "X12 N3 Patient Street Address",
          category: "ADDRESS",
          severity: "high",
          regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
          value: trimmed,
          fieldPath: `NM1[${currentEntityCode}].N3${String(idx).padStart(2, "0")}`,
        });
      }
      continue;
    }

    if (seg.id === "N4" && inPatientLoop) {
      const cityEl = els[1];
      const cityVal = (cityEl?.value ?? "").trim();
      if (cityEl && cityVal && !isPlaceholder(cityVal)) {
        const replacement = vault.getToken("ADDRESS", cityVal, mode);
        if (replacement !== cityVal) {
          addNonOverlappingSpan(spans, {
            start: cityEl.start,
            end: cityEl.end,
            replacement,
            ruleId: "x12-n4-city",
            ruleName: "X12 N4 Patient City",
            category: "ADDRESS",
            severity: "medium",
            regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
            value: cityVal,
            fieldPath: `NM1[${currentEntityCode}].N401`,
          });
        }
      }

      const zipEl = els[3];
      const zipVal = (zipEl?.value ?? "").trim();
      if (zipEl && zipVal && !isPlaceholder(zipVal) && !/^(\d{3}00|00000)$/.test(zipVal)) {
        const replacement = mode === "redact" ? "[REDACTED_ZIP]" : generalizeHipaaZip(zipVal);
        if (replacement !== zipVal) {
          addNonOverlappingSpan(spans, {
            start: zipEl.start,
            end: zipEl.end,
            replacement,
            ruleId: "x12-n4-zip",
            ruleName: "X12 N4 Patient Postal ZIP Code",
            category: "ZIP_POSTAL",
            severity: "high",
            regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
            value: zipVal,
            fieldPath: `NM1[${currentEntityCode}].N403`,
          });
        }
      }
      continue;
    }

    if (seg.id === "DMG" && inPatientLoop) {
      const fmt = (els[1]?.value ?? "").trim().toUpperCase();
      const dobEl = els[2];
      const dobVal = (dobEl?.value ?? "").trim();
      if (dobEl && dobVal && !isPlaceholder(dobVal)) {
        const replacement = transformX12Date(
          dobVal,
          fmt,
          mode,
          vault,
          shiftDays,
          referenceYear,
          capAgeOver89,
          true,
        );
        if (replacement && replacement !== dobVal) {
          addNonOverlappingSpan(spans, {
            start: dobEl.start,
            end: dobEl.end,
            replacement,
            ruleId: "x12-dmg-dob",
            ruleName: "X12 DMG Subscriber/Patient Date of Birth",
            category: "DOB",
            severity: "critical",
            regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
            value: dobVal,
            fieldPath: `NM1[${currentEntityCode}].DMG02`,
          });
        }
      }
      continue;
    }

    if (seg.id === "DTP") {
      const qual = (els[1]?.value ?? "").trim().toUpperCase();
      const fmt = (els[2]?.value ?? "").trim().toUpperCase();
      const dateEl = els[3];
      const dateVal = (dateEl?.value ?? "").trim();
      if (
        dateEl &&
        dateVal &&
        (fmt === "D8" || fmt === "RD8") &&
        (CLINICAL_DTP_QUALIFIERS.has(qual) || inPatientLoop)
      ) {
        const replacement = transformX12Date(
          dateVal,
          fmt,
          mode,
          vault,
          shiftDays,
          referenceYear,
          capAgeOver89,
          false,
        );
        if (replacement && replacement !== dateVal) {
          addNonOverlappingSpan(spans, {
            start: dateEl.start,
            end: dateEl.end,
            replacement,
            ruleId: `x12-dtp-${qual.toLowerCase()}`,
            ruleName: `X12 DTP*${qual} Clinical/Claim Date`,
            category: "DATE",
            severity: "high",
            regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
            value: dateVal,
            fieldPath: `DTP[${qual}].DTP03`,
          });
        }
      }
      continue;
    }

    if (seg.id === "REF") {
      const qual = (els[1]?.value ?? "").trim().toUpperCase();
      const spec = SENSITIVE_REF_QUALIFIERS[qual];
      const refEl = els[2];
      const refVal = (refEl?.value ?? "").trim();
      if (spec && refEl && refVal && !isPlaceholder(refVal)) {
        const replacement = vault.getToken(spec.category, refVal, mode);
        if (replacement !== refVal) {
          addNonOverlappingSpan(spans, {
            start: refEl.start,
            end: refEl.end,
            replacement,
            ruleId: `x12-ref-${qual.toLowerCase()}`,
            ruleName: `X12 REF*${qual} ${spec.label}`,
            category: spec.category,
            severity: spec.severity,
            regulationRef: "45 CFR §164.514(b)(2)(i)(G)/(H)",
            value: refVal,
            fieldPath: `REF[${qual}].REF02`,
          });
        }
      }
      continue;
    }

    if (seg.id === "PER" && inPatientLoop) {
      const contactEl = els[2];
      const contactVal = (contactEl?.value ?? "").trim();
      if (contactEl && contactVal && !isPlaceholder(contactVal)) {
        const replacement = vault.getToken("PATIENT_NAME", contactVal, mode);
        if (replacement !== contactVal) {
          addNonOverlappingSpan(spans, {
            start: contactEl.start,
            end: contactEl.end,
            replacement,
            ruleId: "x12-per-name",
            ruleName: "X12 PER Contact Name",
            category: "PATIENT_NAME",
            severity: "high",
            regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
            value: contactVal,
            fieldPath: `NM1[${currentEntityCode}].PER02`,
          });
        }
      }

      for (const pairIdx of [3, 5, 7]) {
        const q = (els[pairIdx]?.value ?? "").trim().toUpperCase();
        const valEl = els[pairIdx + 1];
        const val = (valEl?.value ?? "").trim();
        if (!valEl || !val || isPlaceholder(val)) continue;
        let category: PhiCategory | undefined;
        let severity: Severity = "high";
        if (PHONE_PER_QUALIFIERS.has(q)) {
          category = "PHONE";
        } else if (q === "EM") {
          category = "EMAIL";
        } else if (q === "UR") {
          category = "URL";
          severity = "medium";
        }
        if (!category) continue;
        const replacement = vault.getToken(category, val, mode);
        if (replacement === val) continue;
        addNonOverlappingSpan(spans, {
          start: valEl.start,
          end: valEl.end,
          replacement,
          ruleId: `x12-per-${q.toLowerCase()}`,
          ruleName: `X12 PER*${q} Contact Endpoint`,
          category,
          severity,
          regulationRef: "45 CFR §164.514(b)(2)(i)(D)/(E)",
          value: val,
          fieldPath: `NM1[${currentEntityCode}].PER${String(pairIdx + 1).padStart(2, "0")}`,
        });
      }
    }
  }

  spans.sort((a, b) => a.start - b.start);
  const findings: PhiFinding[] = spans.map((s) => {
    const loc = getLineAndColumn(input, s.start);
    return {
      ruleId: s.ruleId,
      ruleName: s.ruleName,
      category: s.category,
      severity: s.severity,
      regulationRef: s.regulationRef,
      line: loc.line,
      column: loc.column,
      start: s.start,
      end: s.end,
      maskedValue: maskPhiValue(s.value),
      replacement: s.replacement,
      fieldPath: s.fieldPath,
    };
  });

  if (mode === "redact" || mode === "pseudonymize" || mode === "date-shift") {
    let output = "";
    let cursor = 0;
    for (const span of spans) {
      output += input.slice(cursor, span.start) + span.replacement;
      cursor = span.end;
    }
    output += input.slice(cursor);
    return { output, findings };
  }

  return { output: input, findings };
}
