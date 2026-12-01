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
  isZip?: boolean;
}

// HL7 v2.x segment field indices (1-based PID-2 = parts[2])
const HL7_SEGMENT_SPECS: Record<string, Hl7FieldSpec[]> = {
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
      index: 11,
      category: "ADDRESS",
      ruleId: "hl7-pid-11",
      ruleName: "HL7 PID-11 Patient Address",
      severity: "high",
      isZip: true,
    },
    {
      index: 13,
      category: "PHONE",
      ruleId: "hl7-pid-13",
      ruleName: "HL7 PID-13 Home Phone",
      severity: "high",
    },
    {
      index: 14,
      category: "PHONE",
      ruleId: "hl7-pid-14",
      ruleName: "HL7 PID-14 Business Phone",
      severity: "medium",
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
    },
    {
      index: 5,
      category: "PHONE",
      ruleId: "hl7-nk1-5",
      ruleName: "HL7 NK1-5 Next of Kin Phone",
      severity: "medium",
    },
  ],
  GT1: [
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
    },
    {
      index: 6,
      category: "PHONE",
      ruleId: "hl7-gt1-6",
      ruleName: "HL7 GT1-6 Guarantor Phone",
      severity: "medium",
    },
    {
      index: 12,
      category: "SSN",
      ruleId: "hl7-gt1-12",
      ruleName: "HL7 GT1-12 Guarantor SSN",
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
      index: 16,
      category: "PATIENT_NAME",
      ruleId: "hl7-in1-16",
      ruleName: "HL7 IN1-16 Name of Insured",
      severity: "high",
    },
    {
      index: 36,
      category: "ACCOUNT",
      ruleId: "hl7-in1-36",
      ruleName: "HL7 IN1-36 Policy Number",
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
  ],
  OBR: [
    {
      index: 7,
      category: "DATE",
      ruleId: "hl7-obr-7",
      ruleName: "HL7 OBR-7 Observation Date/Time",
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
  ],
};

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

/**
 * De-identifies HL7 v2.x pipe-delimited messages (`PID`, `NK1`, `GT1`, `IN1`, `PV1`, `OBR`, `OBX`, `NTE`)
 * while preserving `MSH` encoding characters (`|^~\&`), segment counts, and line endings.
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
  let subjectSeed = options.subjectId ?? "hl7-subject";

  // Pre-scan MSH and PID-3 for consistent date-shift seed per patient
  for (const line of lines) {
    if (line.startsWith("MSH") && line.length >= 5) {
      fieldSep = line[3] ?? "|";
      compSep = line[4] ?? "^";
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
  const referenceYear = options.referenceYear ?? 2026;
  const capAgeOver89 = options.capAgeOver89 ?? true;
  if (mode === "date-shift") {
    vault.recordDateShift(subjectSeed, shiftDays);
  }

  const findings: PhiFinding[] = [];
  const transformedLines: string[] = [];

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const rawLine = lines[lineIdx] ?? "";
    if (!rawLine.trim()) {
      transformedLines.push(rawLine);
      continue;
    }

    const parts = rawLine.split(fieldSep);
    const segName = (parts[0] ?? "").trim();

    if (segName === "MSH") {
      // Shift MSH-7 message timestamp (`parts[6]` in MSH because MSH-1 IS the separator!)
      const msh7 = parts[6];
      if (msh7 && /^\d{8,14}/.test(msh7.trim())) {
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
      transformedLines.push(parts.join(fieldSep));
      continue;
    }

    const specs = HL7_SEGMENT_SPECS[segName];
    if (specs) {
      for (const spec of specs) {
        const val = parts[spec.index];
        if (!val || !val.trim()) continue;

        let replacement: string;
        if (spec.isDate) {
          replacement = transformHl7DateField(
            val,
            mode,
            shiftDays,
            referenceYear,
            capAgeOver89,
            Boolean(spec.isBirthDate),
          );
        } else if (spec.isZip && val.includes(compSep)) {
          // PID-11 XAD format: street^other^city^state^zip^country
          const comps = val.split(compSep);
          if (comps[0]?.trim()) comps[0] = vault.getToken("ADDRESS", comps[0], mode);
          if (comps[2]?.trim()) comps[2] = vault.getToken("ADDRESS", comps[2], mode);
          if (comps[4]?.trim()) comps[4] = generalizeHipaaZip(comps[4]);
          replacement = comps.join(compSep);
        } else {
          replacement = vault.getToken(spec.category, val, mode);
        }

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

    // Also scrub free-text OBX-5 and NTE-3 notes
    if (segName === "OBX" && parts[5]) {
      const res = scanAndDeidentifyText(
        parts[5],
        { profile, mode, vault, shiftDays, referenceYear, capAgeOver89 },
        "OBX.5",
      );
      if (res.findings.length > 0) {
        for (const f of res.findings) {
          findings.push({ ...f, line: lineIdx + 1 });
        }
        parts[5] = res.output;
      }
    } else if (segName === "NTE" && parts[3]) {
      const res = scanAndDeidentifyText(
        parts[3],
        { profile, mode, vault, shiftDays, referenceYear, capAgeOver89 },
        "NTE.3",
      );
      if (res.findings.length > 0) {
        for (const f of res.findings) {
          findings.push({ ...f, line: lineIdx + 1 });
        }
        parts[3] = res.output;
      }
    }

    transformedLines.push(parts.join(fieldSep));
  }

  return {
    output: transformedLines.join(eol),
    findings,
  };
}
