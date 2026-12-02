import { generalizeHipaaZip } from "./checksums.js";
import { deriveShiftDays, shiftCompactDate } from "./date-shift.js";
import { maskPhiValue, scanAndDeidentifyText } from "./detectors.js";
import type { DeidentifyMode, JurisdictionProfile, PhiCategory, PhiFinding } from "./types.js";
import type { TokenVault } from "./vault.js";

interface Hl7FieldSpec {
  index: number;
  category: PhiCategory;
  ruleId: string;
  ruleName: string;
  severity: PhiFinding["severity"];
  isDate?: boolean;
  isBirthDate?: boolean;
  isAddress?: boolean;
  isPhone?: boolean;
}

interface KnownPhiEntry {
  original: string;
  replacement: string;
  category: PhiCategory;
  ruleId: string;
  ruleName: string;
  severity: PhiFinding["severity"];
}

// HL7 v2.x segment field indices (1-based for non-MSH segments: PID-2 = parts[2])
const HL7_SEGMENT_SPECS: Record<string, Hl7FieldSpec[]> = {
  EVN: [
    {
      index: 2,
      category: "DATE",
      ruleId: "hl7-evn-2",
      ruleName: "HL7 EVN-2 Recorded Date/Time",
      severity: "medium",
      isDate: true,
    },
    {
      index: 6,
      category: "DATE",
      ruleId: "hl7-evn-6",
      ruleName: "HL7 EVN-6 Event Occurred",
      severity: "medium",
      isDate: true,
    },
  ],
  PID: [
    {
      index: 2,
      category: "MRN",
      ruleId: "hl7-pid-2",
      ruleName: "HL7 PID-2 Patient ID",
      severity: "critical",
    },
    {
      index: 3,
      category: "MRN",
      ruleId: "hl7-pid-3",
      ruleName: "HL7 PID-3 Patient Identifier List",
      severity: "critical",
    },
    {
      index: 4,
      category: "MRN",
      ruleId: "hl7-pid-4",
      ruleName: "HL7 PID-4 Alternate Patient ID",
      severity: "high",
    },
    {
      index: 5,
      category: "PATIENT_NAME",
      ruleId: "hl7-pid-5",
      ruleName: "HL7 PID-5 Patient Name",
      severity: "critical",
    },
    {
      index: 6,
      category: "PATIENT_NAME",
      ruleId: "hl7-pid-6",
      ruleName: "HL7 PID-6 Mother's Maiden Name",
      severity: "high",
    },
    {
      index: 7,
      category: "DOB",
      ruleId: "hl7-pid-7",
      ruleName: "HL7 PID-7 Date of Birth",
      severity: "high",
      isDate: true,
      isBirthDate: true,
    },
    {
      index: 9,
      category: "PATIENT_NAME",
      ruleId: "hl7-pid-9",
      ruleName: "HL7 PID-9 Patient Alias",
      severity: "high",
    },
    {
      index: 11,
      category: "ADDRESS",
      ruleId: "hl7-pid-11",
      ruleName: "HL7 PID-11 Patient Address",
      severity: "high",
      isAddress: true,
    },
    {
      index: 13,
      category: "PHONE",
      ruleId: "hl7-pid-13",
      ruleName: "HL7 PID-13 Home Phone",
      severity: "high",
      isPhone: true,
    },
    {
      index: 14,
      category: "PHONE",
      ruleId: "hl7-pid-14",
      ruleName: "HL7 PID-14 Business Phone",
      severity: "medium",
      isPhone: true,
    },
    {
      index: 18,
      category: "ACCOUNT",
      ruleId: "hl7-pid-18",
      ruleName: "HL7 PID-18 Patient Account Number",
      severity: "high",
    },
    {
      index: 19,
      category: "SSN",
      ruleId: "hl7-pid-19",
      ruleName: "HL7 PID-19 SSN Number",
      severity: "critical",
    },
    {
      index: 20,
      category: "ACCOUNT",
      ruleId: "hl7-pid-20",
      ruleName: "HL7 PID-20 Driver's License Number",
      severity: "critical",
    },
    {
      index: 21,
      category: "MRN",
      ruleId: "hl7-pid-21",
      ruleName: "HL7 PID-21 Mother's Identifier",
      severity: "high",
    },
    {
      index: 23,
      category: "ADDRESS",
      ruleId: "hl7-pid-23",
      ruleName: "HL7 PID-23 Birth Place",
      severity: "medium",
      isAddress: true,
    },
    {
      index: 29,
      category: "DATE",
      ruleId: "hl7-pid-29",
      ruleName: "HL7 PID-29 Patient Death Date/Time",
      severity: "high",
      isDate: true,
    },
  ],
  MRG: [
    {
      index: 1,
      category: "MRN",
      ruleId: "hl7-mrg-1",
      ruleName: "HL7 MRG-1 Prior Patient Identifier List",
      severity: "critical",
    },
    {
      index: 2,
      category: "MRN",
      ruleId: "hl7-mrg-2",
      ruleName: "HL7 MRG-2 Prior Alternate Patient ID",
      severity: "high",
    },
    {
      index: 3,
      category: "ACCOUNT",
      ruleId: "hl7-mrg-3",
      ruleName: "HL7 MRG-3 Prior Patient Account Number",
      severity: "high",
    },
    {
      index: 4,
      category: "MRN",
      ruleId: "hl7-mrg-4",
      ruleName: "HL7 MRG-4 Prior Patient ID",
      severity: "high",
    },
    {
      index: 5,
      category: "MRN",
      ruleId: "hl7-mrg-5",
      ruleName: "HL7 MRG-5 Prior Visit Number",
      severity: "high",
    },
    {
      index: 6,
      category: "ACCOUNT",
      ruleId: "hl7-mrg-6",
      ruleName: "HL7 MRG-6 Prior Alternate Visit ID",
      severity: "high",
    },
    {
      index: 7,
      category: "PATIENT_NAME",
      ruleId: "hl7-mrg-7",
      ruleName: "HL7 MRG-7 Prior Patient Name",
      severity: "critical",
    },
  ],
  NK1: [
    {
      index: 2,
      category: "PATIENT_NAME",
      ruleId: "hl7-nk1-2",
      ruleName: "HL7 NK1-2 Next of Kin Name",
      severity: "high",
    },
    {
      index: 4,
      category: "ADDRESS",
      ruleId: "hl7-nk1-4",
      ruleName: "HL7 NK1-4 Next of Kin Address",
      severity: "medium",
      isAddress: true,
    },
    {
      index: 5,
      category: "PHONE",
      ruleId: "hl7-nk1-5",
      ruleName: "HL7 NK1-5 Next of Kin Phone",
      severity: "medium",
      isPhone: true,
    },
    {
      index: 6,
      category: "PHONE",
      ruleId: "hl7-nk1-6",
      ruleName: "HL7 NK1-6 Next of Kin Business Phone",
      severity: "medium",
      isPhone: true,
    },
    {
      index: 16,
      category: "DOB",
      ruleId: "hl7-nk1-16",
      ruleName: "HL7 NK1-16 Next of Kin Date of Birth",
      severity: "high",
      isDate: true,
      isBirthDate: true,
    },
    {
      index: 33,
      category: "MRN",
      ruleId: "hl7-nk1-33",
      ruleName: "HL7 NK1-33 Next of Kin Identifiers",
      severity: "high",
    },
    {
      index: 37,
      category: "SSN",
      ruleId: "hl7-nk1-37",
      ruleName: "HL7 NK1-37 Next of Kin SSN",
      severity: "critical",
    },
  ],
  GT1: [
    {
      index: 2,
      category: "ACCOUNT",
      ruleId: "hl7-gt1-2",
      ruleName: "HL7 GT1-2 Guarantor Number",
      severity: "high",
    },
    {
      index: 3,
      category: "PATIENT_NAME",
      ruleId: "hl7-gt1-3",
      ruleName: "HL7 GT1-3 Guarantor Name",
      severity: "high",
    },
    {
      index: 5,
      category: "ADDRESS",
      ruleId: "hl7-gt1-5",
      ruleName: "HL7 GT1-5 Guarantor Address",
      severity: "medium",
      isAddress: true,
    },
    {
      index: 6,
      category: "PHONE",
      ruleId: "hl7-gt1-6",
      ruleName: "HL7 GT1-6 Guarantor Home Phone",
      severity: "medium",
      isPhone: true,
    },
    {
      index: 7,
      category: "PHONE",
      ruleId: "hl7-gt1-7",
      ruleName: "HL7 GT1-7 Guarantor Business Phone",
      severity: "medium",
      isPhone: true,
    },
    {
      index: 8,
      category: "DOB",
      ruleId: "hl7-gt1-8",
      ruleName: "HL7 GT1-8 Guarantor Date of Birth",
      severity: "high",
      isDate: true,
      isBirthDate: true,
    },
    {
      index: 12,
      category: "SSN",
      ruleId: "hl7-gt1-12",
      ruleName: "HL7 GT1-12 Guarantor SSN",
      severity: "critical",
    },
    {
      index: 19,
      category: "SSN",
      ruleId: "hl7-gt1-19",
      ruleName: "HL7 GT1-19 Guarantor SSN (Extended)",
      severity: "critical",
    },
  ],
  IN1: [
    {
      index: 2,
      category: "ACCOUNT",
      ruleId: "hl7-in1-2",
      ruleName: "HL7 IN1-2 Insurance Plan ID",
      severity: "high",
    },
    {
      index: 4,
      category: "FACILITY_NAME",
      ruleId: "hl7-in1-4",
      ruleName: "HL7 IN1-4 Insurance Company Name",
      severity: "medium",
    },
    {
      index: 12,
      category: "DATE",
      ruleId: "hl7-in1-12",
      ruleName: "HL7 IN1-12 Plan Effective Date",
      severity: "medium",
      isDate: true,
    },
    {
      index: 13,
      category: "DATE",
      ruleId: "hl7-in1-13",
      ruleName: "HL7 IN1-13 Plan Expiration Date",
      severity: "medium",
      isDate: true,
    },
    {
      index: 16,
      category: "PATIENT_NAME",
      ruleId: "hl7-in1-16",
      ruleName: "HL7 IN1-16 Name of Insured",
      severity: "high",
    },
    {
      index: 18,
      category: "DOB",
      ruleId: "hl7-in1-18",
      ruleName: "HL7 IN1-18 Insured's Date of Birth",
      severity: "high",
      isDate: true,
      isBirthDate: true,
    },
    {
      index: 19,
      category: "ADDRESS",
      ruleId: "hl7-in1-19",
      ruleName: "HL7 IN1-19 Insured's Address",
      severity: "medium",
      isAddress: true,
    },
    {
      index: 36,
      category: "ACCOUNT",
      ruleId: "hl7-in1-36",
      ruleName: "HL7 IN1-36 Policy Number",
      severity: "high",
    },
    {
      index: 49,
      category: "MRN",
      ruleId: "hl7-in1-49",
      ruleName: "HL7 IN1-49 Insured's ID Number",
      severity: "high",
    },
  ],
  IN2: [
    {
      index: 1,
      category: "MRN",
      ruleId: "hl7-in2-1",
      ruleName: "HL7 IN2-1 Insured's Employee ID",
      severity: "high",
    },
    {
      index: 2,
      category: "SSN",
      ruleId: "hl7-in2-2",
      ruleName: "HL7 IN2-2 Insured's Social Security Number",
      severity: "critical",
    },
    {
      index: 6,
      category: "ACCOUNT",
      ruleId: "hl7-in2-6",
      ruleName: "HL7 IN2-6 Medicaid Case Number",
      severity: "high",
    },
    {
      index: 7,
      category: "ACCOUNT",
      ruleId: "hl7-in2-7",
      ruleName: "HL7 IN2-7 Medicaid/Medicare ID",
      severity: "high",
    },
    {
      index: 8,
      category: "ACCOUNT",
      ruleId: "hl7-in2-8",
      ruleName: "HL7 IN2-8 Medicaid Case Name",
      severity: "high",
    },
    {
      index: 61,
      category: "ACCOUNT",
      ruleId: "hl7-in2-61",
      ruleName: "HL7 IN2-61 Patient Member Number",
      severity: "high",
    },
    {
      index: 63,
      category: "PHONE",
      ruleId: "hl7-in2-63",
      ruleName: "HL7 IN2-63 Patient Contact Phone",
      severity: "medium",
      isPhone: true,
    },
    {
      index: 70,
      category: "PATIENT_NAME",
      ruleId: "hl7-in2-70",
      ruleName: "HL7 IN2-70 Insured's Contact Person Name",
      severity: "high",
    },
  ],
  PV1: [
    {
      index: 7,
      category: "PRACTITIONER_NAME",
      ruleId: "hl7-pv1-7",
      ruleName: "HL7 PV1-7 Attending Doctor",
      severity: "medium",
    },
    {
      index: 8,
      category: "PRACTITIONER_NAME",
      ruleId: "hl7-pv1-8",
      ruleName: "HL7 PV1-8 Referring Doctor",
      severity: "medium",
    },
    {
      index: 19,
      category: "MRN",
      ruleId: "hl7-pv1-19",
      ruleName: "HL7 PV1-19 Visit Number",
      severity: "high",
    },
    {
      index: 44,
      category: "DATE",
      ruleId: "hl7-pv1-44",
      ruleName: "HL7 PV1-44 Admit Date/Time",
      severity: "medium",
      isDate: true,
    },
    {
      index: 45,
      category: "DATE",
      ruleId: "hl7-pv1-45",
      ruleName: "HL7 PV1-45 Discharge Date/Time",
      severity: "medium",
      isDate: true,
    },
    {
      index: 50,
      category: "MRN",
      ruleId: "hl7-pv1-50",
      ruleName: "HL7 PV1-50 Alternate Visit ID",
      severity: "high",
    },
  ],
  ORC: [
    {
      index: 2,
      category: "ACCOUNT",
      ruleId: "hl7-orc-2",
      ruleName: "HL7 ORC-2 Placer Order Number",
      severity: "high",
    },
    {
      index: 3,
      category: "ACCOUNT",
      ruleId: "hl7-orc-3",
      ruleName: "HL7 ORC-3 Filler Order Number",
      severity: "high",
    },
    {
      index: 4,
      category: "ACCOUNT",
      ruleId: "hl7-orc-4",
      ruleName: "HL7 ORC-4 Placer Group Number",
      severity: "high",
    },
    {
      index: 9,
      category: "DATE",
      ruleId: "hl7-orc-9",
      ruleName: "HL7 ORC-9 Date/Time of Transaction",
      severity: "medium",
      isDate: true,
    },
    {
      index: 15,
      category: "DATE",
      ruleId: "hl7-orc-15",
      ruleName: "HL7 ORC-15 Order Effective Date/Time",
      severity: "medium",
      isDate: true,
    },
  ],
  OBR: [
    {
      index: 2,
      category: "ACCOUNT",
      ruleId: "hl7-obr-2",
      ruleName: "HL7 OBR-2 Placer Order Number",
      severity: "high",
    },
    {
      index: 3,
      category: "ACCOUNT",
      ruleId: "hl7-obr-3",
      ruleName: "HL7 OBR-3 Filler Order Number",
      severity: "high",
    },
    {
      index: 6,
      category: "DATE",
      ruleId: "hl7-obr-6",
      ruleName: "HL7 OBR-6 Requested Date/Time",
      severity: "medium",
      isDate: true,
    },
    {
      index: 7,
      category: "DATE",
      ruleId: "hl7-obr-7",
      ruleName: "HL7 OBR-7 Observation Date/Time",
      severity: "medium",
      isDate: true,
    },
    {
      index: 8,
      category: "DATE",
      ruleId: "hl7-obr-8",
      ruleName: "HL7 OBR-8 Observation End Date/Time",
      severity: "medium",
      isDate: true,
    },
    {
      index: 14,
      category: "DATE",
      ruleId: "hl7-obr-14",
      ruleName: "HL7 OBR-14 Specimen Received Date/Time",
      severity: "medium",
      isDate: true,
    },
    {
      index: 16,
      category: "PRACTITIONER_NAME",
      ruleId: "hl7-obr-16",
      ruleName: "HL7 OBR-16 Ordering Provider",
      severity: "medium",
    },
    {
      index: 22,
      category: "DATE",
      ruleId: "hl7-obr-22",
      ruleName: "HL7 OBR-22 Results Rpt/Status Chng",
      severity: "medium",
      isDate: true,
    },
    {
      index: 36,
      category: "DATE",
      ruleId: "hl7-obr-36",
      ruleName: "HL7 OBR-36 Scheduled Date/Time",
      severity: "medium",
      isDate: true,
    },
  ],
  OBX: [
    {
      index: 14,
      category: "DATE",
      ruleId: "hl7-obx-14",
      ruleName: "HL7 OBX-14 Date/Time of Observation",
      severity: "medium",
      isDate: true,
    },
    {
      index: 19,
      category: "DATE",
      ruleId: "hl7-obx-19",
      ruleName: "HL7 OBX-19 Date/Time of Analysis",
      severity: "medium",
      isDate: true,
    },
  ],
  SPM: [
    {
      index: 17,
      category: "DATE",
      ruleId: "hl7-spm-17",
      ruleName: "HL7 SPM-17 Specimen Collection Date/Time",
      severity: "medium",
      isDate: true,
    },
    {
      index: 18,
      category: "DATE",
      ruleId: "hl7-spm-18",
      ruleName: "HL7 SPM-18 Specimen Received Date/Time",
      severity: "medium",
      isDate: true,
    },
  ],
};

// Free-text narrative fields scanned generically beyond exact known-value propagation.
const HL7_FREE_TEXT_FIELDS: Record<string, number[]> = {
  OBX: [5],
  NTE: [3],
  OBR: [13],
  ORC: [16],
};

const VAULT_TOKEN_RE = /\[[A-Z0-9_]+(?:_[0-9]+)?\]|\[REDACTED_[A-Z_]+\]/g;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isHl7ExplicitNull(raw: string | undefined): boolean {
  if (!raw) return true;
  const trimmed = raw.trim();
  return !trimmed || trimmed === '""';
}

function transformHl7DateField(
  raw: string,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
): string {
  const trimmed = raw.trim();
  if (mode === "date-shift") {
    return shiftCompactDate(trimmed, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
  }
  const yr = trimmed.slice(0, 4);
  if (/^\d{4}$/.test(yr)) {
    if (isBirthDate && capAgeOver89 && referenceYear - Number(yr) > 89) {
      return "1900";
    }
    return yr;
  }
  return "[REDACTED_DATE]";
}

function addKnownPhi(
  knownMap: Map<string, KnownPhiEntry>,
  original: string,
  replacement: string,
  spec: Pick<Hl7FieldSpec, "category" | "ruleId" | "ruleName" | "severity">,
  minLen = 2,
): void {
  const clean = original.trim();
  if (clean.length < minLen || clean === '""' || VAULT_TOKEN_RE.test(clean)) {
    VAULT_TOKEN_RE.lastIndex = 0;
    return;
  }
  VAULT_TOKEN_RE.lastIndex = 0;
  const key = clean.toLowerCase();
  if (!knownMap.has(key)) {
    knownMap.set(key, {
      original: clean,
      replacement,
      category: spec.category,
      ruleId: spec.ruleId,
      ruleName: spec.ruleName,
      severity: spec.severity,
    });
  }
}

function registerIdentifierVariants(
  knownMap: Map<string, KnownPhiEntry>,
  rawRep: string,
  compSep: string,
  replacement: string,
  spec: Hl7FieldSpec,
): void {
  const rep = rawRep.trim();
  if (isHl7ExplicitNull(rep)) return;

  const comp0 = rep.split(compSep)[0]?.trim() ?? rep;
  const registerSingle = (candidate: string): void => {
    if (candidate.length < 3 || candidate === '""') return;
    addKnownPhi(knownMap, candidate, replacement, spec, 3);
    const digitsOnly = candidate.replace(/\D/g, "");
    if (/^\d{9}$/.test(candidate)) {
      addKnownPhi(
        knownMap,
        `${digitsOnly.slice(0, 3)}-${digitsOnly.slice(3, 5)}-${digitsOnly.slice(5)}`,
        replacement,
        spec,
        9,
      );
    } else if (/^\d{3}-\d{2}-\d{4}$/.test(candidate)) {
      addKnownPhi(knownMap, digitsOnly, replacement, spec, 9);
    }
  };

  if (rep.length >= 4) {
    registerSingle(rep);
  }
  if (!/^\d{1,2}$/.test(comp0)) {
    registerSingle(comp0);
  }
}

function registerNameVariants(
  knownMap: Map<string, KnownPhiEntry>,
  rawRep: string,
  compSep: string,
  replacement: string,
  spec: Hl7FieldSpec,
): void {
  const rep = rawRep.trim();
  if (isHl7ExplicitNull(rep)) return;
  addKnownPhi(knownMap, rep, replacement, spec, 3);

  const comps = rep.split(compSep).map((c) => c.trim());
  const isPractitioner = spec.category === "PRACTITIONER_NAME";
  // XCN practitioners often carry ID^Family^Given; XPN patients carry Family^Given^Middle^Suffix^Prefix.
  const startIdx = isPractitioner && comps[0] && /\d/.test(comps[0]) ? 1 : 0;
  const family = comps[startIdx] ?? "";
  const given = comps[startIdx + 1] ?? "";
  const middle = comps[startIdx + 2] ?? "";

  if (given && family) {
    addKnownPhi(knownMap, `${given} ${family}`, replacement, spec, 4);
    addKnownPhi(knownMap, `${family} ${given}`, replacement, spec, 4);
    addKnownPhi(knownMap, `${family}, ${given}`, replacement, spec, 4);
  }

  // Only register alphabetic name tokens from Family/Given/Middle (never Suffix/Prefix like JR/DR).
  for (const part of [family, given, middle]) {
    for (const word of part.split(/\s+/)) {
      if (/^[A-Za-z][A-Za-z'-]{1,}$/.test(word)) {
        addKnownPhi(knownMap, word, replacement, spec, 2);
      }
    }
  }
}

function registerPhoneVariants(
  knownMap: Map<string, KnownPhiEntry>,
  rawRep: string,
  compSep: string,
  replacement: string,
  spec: Hl7FieldSpec,
): void {
  const comps = rawRep.split(compSep);
  for (const idx of [0, 3, 5, 6, 11]) {
    const val = comps[idx]?.trim();
    if (!val || isHl7ExplicitNull(val)) continue;
    addKnownPhi(knownMap, val, replacement, spec, 6);
    const digits = val.replace(/\D/g, "");
    if (digits.length === 10) {
      addKnownPhi(knownMap, digits, replacement, spec, 10);
      addKnownPhi(
        knownMap,
        `${digits.slice(0, 3)}-${digits.slice(3, 6)}-${digits.slice(6)}`,
        replacement,
        spec,
        10,
      );
      addKnownPhi(
        knownMap,
        `(${digits.slice(0, 3)}) ${digits.slice(3, 6)}-${digits.slice(6)}`,
        replacement,
        spec,
        10,
      );
      addKnownPhi(knownMap, `${digits.slice(3, 6)}-${digits.slice(6)}`, replacement, spec, 8);
    } else if (digits.length === 7) {
      addKnownPhi(knownMap, `${digits.slice(0, 3)}-${digits.slice(3)}`, replacement, spec, 8);
    }
  }
}

function registerDateVariants(
  knownMap: Map<string, KnownPhiEntry>,
  rawDate: string,
  replacement: string,
  spec: Hl7FieldSpec,
): void {
  const m = rawDate.trim().match(/^(\d{4})(\d{2})(\d{2})/);
  if (!m) return;
  const yr = m[1] ?? "";
  const mo = m[2] ?? "";
  const dy = m[3] ?? "";
  addKnownPhi(knownMap, rawDate.trim(), replacement, spec, 8);
  addKnownPhi(knownMap, `${yr}${mo}${dy}`, replacement, spec, 8);
  addKnownPhi(knownMap, `${yr}-${mo}-${dy}`, replacement, spec, 8);
  addKnownPhi(knownMap, `${mo}/${dy}/${yr}`, replacement, spec, 8);
  addKnownPhi(knownMap, `${Number(mo)}/${Number(dy)}/${yr}`, replacement, spec, 8);
}

function scrubHl7AddressRep(
  rep: string,
  compSep: string,
  mode: DeidentifyMode,
  vault: TokenVault,
): string {
  if (!rep.includes(compSep)) {
    return vault.getToken("ADDRESS", rep, mode);
  }
  const comps = rep.split(compSep);
  // XAD: 0=street, 1=apt/suite, 2=city, 3=state, 4=zip, 5=country, 8=county
  for (const idx of [0, 1, 2, 8]) {
    const val = comps[idx];
    if (val && !isHl7ExplicitNull(val)) {
      comps[idx] = vault.getToken("ADDRESS", val, mode);
    }
  }
  if (comps[4] && !isHl7ExplicitNull(comps[4])) {
    comps[4] = generalizeHipaaZip(comps[4]);
  }
  return comps.join(compSep);
}

function scrubHl7DateRep(
  rep: string,
  compSep: string,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
  knownMap: Map<string, KnownPhiEntry>,
  spec: Hl7FieldSpec,
): string {
  const parts = rep.split(compSep);
  return parts
    .map((part) => {
      if (isHl7ExplicitNull(part)) return part;
      const nextDate = transformHl7DateField(
        part,
        mode,
        shiftDays,
        referenceYear,
        capAgeOver89,
        isBirthDate,
      );
      if (nextDate !== part) {
        registerDateVariants(knownMap, part, nextDate, spec);
      }
      return nextDate;
    })
    .join(compSep);
}

function applyOutsideTokens(text: string, transformChunk: (chunk: string) => string): string {
  VAULT_TOKEN_RE.lastIndex = 0;
  let out = "";
  let cursor = 0;
  let match = VAULT_TOKEN_RE.exec(text);
  while (match !== null) {
    if (match.index > cursor) {
      out += transformChunk(text.slice(cursor, match.index));
    }
    out += match[0];
    cursor = match.index + match[0].length;
    match = VAULT_TOKEN_RE.exec(text);
  }
  if (cursor < text.length) {
    out += transformChunk(text.slice(cursor));
  }
  return out;
}

/**
 * De-identifies HL7 v2.x delimited messages (`MSH`, `EVN`, `PID`, `MRG`, `NK1`, `GT1`, `IN1`, `IN2`,
 * `PV1`, `ORC`, `OBR`, `OBX`, `SPM`, `NTE`, and custom `Z*` segments) with repetition (`~`) splitting,
 * full component scrubbing (including apt/suite and county), and message-wide known-PHI propagation.
 */
export function processHl7v2(
  message: string,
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
  const eol = message.includes("\r\n") ? "\r\n" : message.includes("\r") ? "\r" : "\n";
  const lines = message.split(/\r\n|\r|\n/);

  let fieldSep = "|";
  let compSep = "^";
  let repSep = "~";
  let subjectSeed = options.subjectId ?? "hl7-subject";

  // Pre-scan MSH encoding characters (`|^~\&`) and PID-3 for deterministic per-subject date shifts.
  for (const line of lines) {
    if (line.startsWith("MSH") && line.length >= 6) {
      fieldSep = line[3] ?? "|";
      compSep = line[4] ?? "^";
      repSep = line[5] ?? "~";
    }
    if (line.startsWith(`PID${fieldSep}`)) {
      const pidParts = line.split(fieldSep);
      if (pidParts[3]?.trim()) {
        subjectSeed = options.subjectId ?? pidParts[3].trim();
        break;
      }
    }
  }

  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectSeed);
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  if (mode === "date-shift") {
    vault.recordDateShift(subjectSeed, shiftDays);
  }

  const findings: PhiFinding[] = [];
  const knownPhi = new Map<string, KnownPhiEntry>();
  const parsedSegments: Array<{ lineIdx: number; segName: string; parts: string[] }> = [];

  // Pass 1: Structured HL7 segment/field rules with repetition (~) & component (^) awareness.
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const rawLine = lines[lineIdx] ?? "";
    if (!rawLine.trim()) {
      parsedSegments.push({ lineIdx, segName: "", parts: [rawLine] });
      continue;
    }

    const parts = rawLine.split(fieldSep);
    const segName = (parts[0] ?? "").trim();

    if (segName === "MSH") {
      // Shift MSH-7 message timestamp (`parts[6]` because MSH-1 is the separator itself).
      const msh7 = parts[6];
      if (msh7 && !isHl7ExplicitNull(msh7) && /^\d{8,14}/.test(msh7.trim())) {
        const nextDate = transformHl7DateField(
          msh7,
          mode,
          shiftDays,
          referenceYear,
          capAgeOver89,
          false,
        );
        if (nextDate !== msh7) {
          findings.push({
            ruleId: "hl7-msh-7",
            ruleName: "HL7 MSH-7 Message Timestamp",
            category: "DATE",
            severity: "low",
            regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
            line: lineIdx + 1,
            column: 1,
            start: 0,
            end: 0,
            maskedValue: maskPhiValue(msh7),
            replacement: nextDate,
            fieldPath: "MSH.7",
          });
          parts[6] = nextDate;
        }
      }
      parsedSegments.push({ lineIdx, segName, parts });
      continue;
    }

    const specs = HL7_SEGMENT_SPECS[segName];
    if (specs) {
      for (const spec of specs) {
        const val = parts[spec.index];
        if (isHl7ExplicitNull(val) || val === undefined) continue;

        const reps = val.split(repSep);
        const transformedReps = reps.map((rep) => {
          if (isHl7ExplicitNull(rep)) return rep;

          if (spec.isDate) {
            return scrubHl7DateRep(
              rep,
              compSep,
              mode,
              shiftDays,
              referenceYear,
              capAgeOver89,
              Boolean(spec.isBirthDate),
              knownPhi,
              spec,
            );
          }
          if (spec.isAddress) {
            return scrubHl7AddressRep(rep, compSep, mode, vault);
          }

          const token = vault.getToken(spec.category, rep, mode);
          if (spec.category === "PATIENT_NAME" || spec.category === "PRACTITIONER_NAME") {
            registerNameVariants(knownPhi, rep, compSep, token, spec);
          } else if (spec.isPhone) {
            registerPhoneVariants(knownPhi, rep, compSep, token, spec);
          } else {
            registerIdentifierVariants(knownPhi, rep, compSep, token, spec);
          }
          return token;
        });

        const replacement = transformedReps.join(repSep);
        if (replacement !== val) {
          findings.push({
            ruleId: spec.ruleId,
            ruleName: spec.ruleName,
            category: spec.category,
            severity: spec.severity,
            regulationRef: "45 CFR §164.514(b)(2)",
            line: lineIdx + 1,
            column: 1,
            start: 0,
            end: 0,
            maskedValue: maskPhiValue(val),
            replacement,
            fieldPath: `${segName}.${spec.index}`,
          });
          parts[spec.index] = replacement;
        }
      }
    }

    parsedSegments.push({ lineIdx, segName, parts });
  }

  // Pass 2: Propagate known structured PHI across every non-MSH-1/2 field (including OBX-5, NTE-3, OBR-13, Z* segments).
  const knownEntries = Array.from(knownPhi.values()).sort(
    (a, b) => b.original.length - a.original.length,
  );
  const knownRegex =
    knownEntries.length > 0
      ? new RegExp(
          `(?<![A-Za-z0-9])(?:${knownEntries.map((e) => escapeRegExp(e.original)).join("|")})(?![A-Za-z0-9])`,
          "gi",
        )
      : null;

  for (const seg of parsedSegments) {
    if (!seg.segName) continue;
    const isUnknownZSegment = seg.segName.startsWith("Z") && !HL7_SEGMENT_SPECS[seg.segName];
    const freeTextIndices = new Set(HL7_FREE_TEXT_FIELDS[seg.segName] ?? []);
    const startIdx = seg.segName === "MSH" ? 2 : 1;

    for (let idx = startIdx; idx < seg.parts.length; idx++) {
      const fieldVal = seg.parts[idx];
      if (isHl7ExplicitNull(fieldVal) || fieldVal === undefined) continue;
      const fieldPath = `${seg.segName}.${seg.segName === "MSH" ? idx + 1 : idx}`;

      let updated = fieldVal;
      if (knownRegex) {
        updated = applyOutsideTokens(updated, (chunk) => {
          knownRegex.lastIndex = 0;
          return chunk.replace(knownRegex, (matched) => {
            const entry = knownPhi.get(matched.trim().toLowerCase());
            if (!entry) return matched;
            findings.push({
              ruleId: `${entry.ruleId}-propagated`,
              ruleName: `${entry.ruleName} (Cross-Field)`,
              category: entry.category,
              severity: entry.severity,
              regulationRef: "45 CFR §164.514(b)(2)",
              line: seg.lineIdx + 1,
              column: 1,
              start: 0,
              end: 0,
              maskedValue: maskPhiValue(matched),
              replacement: entry.replacement,
              fieldPath,
            });
            return entry.replacement;
          });
        });
      }

      // Pass 3: Run generic PHI pattern detection on free-text fields and Z* segments outside existing tokens.
      if (isUnknownZSegment || freeTextIndices.has(idx)) {
        updated = applyOutsideTokens(updated, (chunk) => {
          const res = scanAndDeidentifyText(
            chunk,
            { profile, mode, vault, shiftDays, referenceYear, capAgeOver89 },
            fieldPath,
          );
          for (const f of res.findings) {
            findings.push({ ...f, line: seg.lineIdx + 1 });
          }
          return res.output;
        });
      }

      seg.parts[idx] = updated;
    }
  }

  const transformedLines = parsedSegments.map((seg) =>
    seg.segName ? seg.parts.join(fieldSep) : (seg.parts[0] ?? ""),
  );

  return {
    output: transformedLines.join(eol),
    findings,
  };
}
