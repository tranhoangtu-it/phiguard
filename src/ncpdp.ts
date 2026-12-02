import { generalizeHipaaZip } from "./checksums.js";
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

interface NcpdpSpanEdit {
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

interface TagRuleSpec {
  tag: string;
  ruleId: string;
  ruleName: string;
  category: PhiCategory;
  severity: Severity;
  regulationRef: string;
  isZip?: boolean;
  prescriberCategory?: PhiCategory;
  prescriberSeverity?: Severity;
}

const NCPDP_SIMPLE_RULES: ReadonlyArray<TagRuleSpec> = [
  {
    tag: "LastName",
    ruleId: "ncpdp-last-name",
    ruleName: "NCPDP SCRIPT <LastName>",
    category: "PATIENT_NAME",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
    prescriberCategory: "PRACTITIONER_NAME",
    prescriberSeverity: "medium",
  },
  {
    tag: "FirstName",
    ruleId: "ncpdp-first-name",
    ruleName: "NCPDP SCRIPT <FirstName>",
    category: "PATIENT_NAME",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
    prescriberCategory: "PRACTITIONER_NAME",
    prescriberSeverity: "medium",
  },
  {
    tag: "MiddleName",
    ruleId: "ncpdp-middle-name",
    ruleName: "NCPDP SCRIPT <MiddleName>",
    category: "PATIENT_NAME",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
    prescriberCategory: "PRACTITIONER_NAME",
    prescriberSeverity: "low",
  },
  {
    tag: "Suffix",
    ruleId: "ncpdp-name-suffix",
    ruleName: "NCPDP SCRIPT <Suffix>",
    category: "PATIENT_NAME",
    severity: "low",
    regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
  },
  {
    tag: "AddressLine1",
    ruleId: "ncpdp-addr-line1",
    ruleName: "NCPDP SCRIPT <AddressLine1>",
    category: "ADDRESS",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  {
    tag: "AddressLine2",
    ruleId: "ncpdp-addr-line2",
    ruleName: "NCPDP SCRIPT <AddressLine2>",
    category: "ADDRESS",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  {
    tag: "City",
    ruleId: "ncpdp-addr-city",
    ruleName: "NCPDP SCRIPT <City>",
    category: "ADDRESS",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
  },
  {
    tag: "PostalCode",
    ruleId: "ncpdp-addr-zip",
    ruleName: "NCPDP SCRIPT <PostalCode>",
    category: "ZIP_POSTAL",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
    isZip: true,
  },
  {
    tag: "Number",
    ruleId: "ncpdp-comm-phone",
    ruleName: "NCPDP SCRIPT <Number> (Phone/Fax)",
    category: "PHONE",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(D)-(E)",
  },
  {
    tag: "ElectronicMail",
    ruleId: "ncpdp-comm-email",
    ruleName: "NCPDP SCRIPT <ElectronicMail>",
    category: "EMAIL",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(F)",
  },
  {
    tag: "SocialSecurity",
    ruleId: "ncpdp-id-ssn",
    ruleName: "NCPDP SCRIPT <SocialSecurity>",
    category: "SSN",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(G)",
  },
  {
    tag: "MedicalRecordIdentificationNumberEHR",
    ruleId: "ncpdp-id-mrn",
    ruleName: "NCPDP SCRIPT <MedicalRecordIdentificationNumberEHR>",
    category: "MRN",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(H)",
  },
  {
    tag: "MedicareNumber",
    ruleId: "ncpdp-id-mbi",
    ruleName: "NCPDP SCRIPT <MedicareNumber>",
    category: "MEDICARE_MBI",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(I)",
  },
  {
    tag: "MedicaidNumber",
    ruleId: "ncpdp-id-medicaid",
    ruleName: "NCPDP SCRIPT <MedicaidNumber>",
    category: "ACCOUNT",
    severity: "critical",
    regulationRef: "45 CFR §164.514(b)(2)(i)(I)",
  },
  {
    tag: "PatientAccountNumber",
    ruleId: "ncpdp-id-account",
    ruleName: "NCPDP SCRIPT <PatientAccountNumber>",
    category: "ACCOUNT",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(J)",
  },
  {
    tag: "NPINumber",
    ruleId: "ncpdp-id-npi",
    ruleName: "NCPDP SCRIPT <NPINumber>",
    category: "NPI",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
  },
  {
    tag: "DEANumber",
    ruleId: "ncpdp-id-dea",
    ruleName: "NCPDP SCRIPT <DEANumber>",
    category: "DEA",
    severity: "high",
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
  },
  {
    tag: "MutuallyDefined",
    ruleId: "ncpdp-id-mutually-defined",
    ruleName: "NCPDP SCRIPT <MutuallyDefined>",
    category: "ACCOUNT",
    severity: "medium",
    regulationRef: "45 CFR §164.514(b)(2)(i)(R)",
  },
];

const NCPDP_SIMPLE_RULE_MAP = new Map(NCPDP_SIMPLE_RULES.map((r) => [r.tag, r]));

function isPlaceholderValue(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length === 0 || /^\[[A-Z0-9_]+\]$/.test(trimmed);
}

function addNonOverlappingSpan(spans: NcpdpSpanEdit[], candidate: NcpdpSpanEdit): void {
  if (candidate.start >= candidate.end) return;
  if (spans.some((s) => candidate.start < s.end && candidate.end > s.start)) return;
  spans.push(candidate);
}

function escapeRegExpLiteral(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Returns true when input looks like an NCPDP SCRIPT e-Prescribing XML message
 * (`<Message>` + `<NewRx>`/`<RxRenewalRequest>`/`<RxChangeRequest>`/`<RxFill>`/`<MedicationPrescribed>`).
 */
export function isNcpdpScriptXml(input: string): boolean {
  const trimmed = input.trimStart();
  if (!trimmed.startsWith("<")) return false;
  if (trimmed.includes("http://www.ncpdp.org/schema/SCRIPT")) {
    return true;
  }
  const hasMessageRoot = /<(?:[A-Za-z0-9_-]+:)?Message\b/.test(trimmed);
  const hasTx =
    /<(?:[A-Za-z0-9_-]+:)?(?:NewRx|RxRenewalRequest|RxRenewalResponse|RxChangeRequest|RxChangeResponse|RxFill|CancelRx|CancelRxResponse)\b/.test(
      trimmed,
    );
  const hasPatientOrRx =
    /<(?:[A-Za-z0-9_-]+:)?(?:HumanPatient|NonHumanPatient|MedicationPrescribed)\b/.test(trimmed);
  return (hasMessageRoot && (hasTx || hasPatientOrRx)) || (hasTx && hasPatientOrRx);
}

function extractNcpdpSubjectId(xml: string): string | undefined {
  const patientSection = xml.match(
    /<(?:[A-Za-z0-9_-]+:)?(?:Human)?Patient\b[\s\S]*?<\/(?:[A-Za-z0-9_-]+:)?(?:Human)?Patient>/,
  )?.[0];
  if (!patientSection) return undefined;
  const idMatch = patientSection.match(
    /<(?:[A-Za-z0-9_-]+:)?(?:MedicalRecordIdentificationNumberEHR|SocialSecurity|MedicareNumber|MedicaidNumber|PatientAccountNumber|MutuallyDefined)\b[^>]*>([^<]+)<\//,
  );
  const val = idMatch?.[1]?.trim();
  return val && !isPlaceholderValue(val) ? val : undefined;
}

function isInsideSection(xml: string, pos: number, sectionTag: string): boolean {
  const prefix = xml.slice(0, pos);
  const openRe = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${sectionTag}\\b[^>]*>`, "g");
  const closeRe = new RegExp(`</(?:[A-Za-z0-9_-]+:)?${sectionTag}>`, "g");
  let lastOpen = -1;
  let lastClose = -1;
  for (let m = openRe.exec(prefix); m !== null; m = openRe.exec(prefix)) {
    lastOpen = m.index;
  }
  for (let m = closeRe.exec(prefix); m !== null; m = closeRe.exec(prefix)) {
    lastClose = m.index;
  }
  return lastOpen > lastClose;
}

function transformNcpdpDateValue(
  raw: string,
  mode: DeidentifyMode,
  shiftDays: number,
  referenceYear: number,
  capAgeOver89: boolean,
  isBirthDate: boolean,
): string {
  const trimmed = raw.trim();
  if (/^\d{4}$/.test(trimmed)) {
    const yr = Number(trimmed);
    if (isBirthDate && capAgeOver89 && referenceYear - yr > 89) {
      return "1900";
    }
    return trimmed;
  }
  if (/^\d{8}$/.test(trimmed)) {
    if (mode === "date-shift") {
      return shiftCompactDate(trimmed, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
    }
    const yr = Number(trimmed.slice(0, 4));
    if (isBirthDate && capAgeOver89 && referenceYear - yr > 89) {
      return "19000101";
    }
    return trimmed.slice(0, 4);
  }
  if (/^\d{4}-\d{2}-\d{2}/.test(trimmed)) {
    if (mode === "date-shift") {
      return shiftIsoDate(trimmed, { shiftDays, referenceYear, capAgeOver89 }, isBirthDate);
    }
    const yr = Number(trimmed.slice(0, 4));
    if (isBirthDate && capAgeOver89 && referenceYear - yr > 89) {
      return "1900-01-01";
    }
    return trimmed.slice(0, 4);
  }
  return mode === "date-shift" ? trimmed : "[REDACTED_DATE]";
}

function collectPatientNamePhrases(xml: string): string[] {
  const phrases: string[] = [];
  const patientMatches = xml.match(
    /<(?:[A-Za-z0-9_-]+:)?(?:Human)?Patient\b[\s\S]*?<\/(?:[A-Za-z0-9_-]+:)?(?:Human)?Patient>/g,
  );
  for (const block of patientMatches ?? []) {
    const first = block.match(/<(?:[A-Za-z0-9_-]+:)?FirstName\b[^>]*>([^<]+)<\//)?.[1]?.trim();
    const last = block.match(/<(?:[A-Za-z0-9_-]+:)?LastName\b[^>]*>([^<]+)<\//)?.[1]?.trim();
    if (first && !isPlaceholderValue(first) && last && !isPlaceholderValue(last)) {
      phrases.push(`${first} ${last}`, `${last}, ${first}`);
    }
    if (first && !isPlaceholderValue(first) && first.length >= 3) phrases.push(first);
    if (last && !isPlaceholderValue(last) && last.length >= 3) phrases.push(last);
  }
  return [...new Set(phrases)].sort((a, b) => b.length - a.length);
}

/**
 * De-identifies NCPDP SCRIPT e-Prescribing XML messages (`NewRx`, `RxRenewalRequest`, `RxChangeRequest`, `RxFill`)
 * with zero external parser dependencies, scrubbing patient/prescriber demographics, DOB (`>89` age cap),
 * SSN/MRN/MBI/DEA/NPI identifiers, addresses, 3-digit HIPAA ZIPs, and PHI inside `<SigText>` / `<Note>`,
 * while keeping drug descriptions, NDC/RxNorm codes, quantities, days supply, and ICD diagnoses intact.
 */
export function processNcpdpScriptXml(
  input: string,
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
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const subjectId = options.subjectId ?? extractNcpdpSubjectId(input) ?? "default-subject";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectId);

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const spans: NcpdpSpanEdit[] = [];
  const patientPhrases = collectPatientNamePhrases(input);

  // 1. De-identify `<DateOfBirth><Date>...</Date></DateOfBirth>` and clinical date containers (`WrittenDate`, `EffectiveDate`, `LastFillDate`)
  const dateContainerRegex =
    /<(?:([A-Za-z0-9_-]+):)?(DateOfBirth|WrittenDate|EffectiveDate|LastFillDate|SentTime)\b[^>]*>([\s\S]*?)<\/(?:\1:)?\2>/g;
  for (let m = dateContainerRegex.exec(input); m !== null; m = dateContainerRegex.exec(input)) {
    const containerTag = m[2] ?? "WrittenDate";
    const block = m[3] ?? "";
    const blockStart = m.index + m[0].indexOf(">") + 1;
    const isBirthDate = containerTag === "DateOfBirth";

    const leafRe = /<(?:([A-Za-z0-9_-]+):)?(Date|DateTime)(?:\s[^>]*)?>([^<]+)<\/(?:\1:)?\2>/g;
    for (let lm = leafRe.exec(block); lm !== null; lm = leafRe.exec(block)) {
      const inner = lm[3] ?? "";
      const trimmed = inner.trim();
      if (isPlaceholderValue(trimmed) || /^1900(?:-01-01|0101)?$/.test(trimmed)) continue;

      const replacement = transformNcpdpDateValue(
        trimmed,
        mode,
        shiftDays,
        referenceYear,
        capAgeOver89,
        isBirthDate,
      );
      if (replacement === trimmed) continue;

      const valOffset = lm[0].indexOf(">") + 1 + inner.indexOf(trimmed);
      addNonOverlappingSpan(spans, {
        start: blockStart + lm.index + valOffset,
        end: blockStart + lm.index + valOffset + trimmed.length,
        replacement,
        ruleId: isBirthDate ? "ncpdp-birth-date" : "ncpdp-clinical-date",
        ruleName: `NCPDP SCRIPT <${containerTag}>`,
        category: isBirthDate ? "DOB" : "DATE",
        severity: isBirthDate ? "high" : "low",
        regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
        value: trimmed,
        fieldPath: `Message.${containerTag}.${lm[2] ?? "Date"}`,
      });
    }
  }

  // 2. De-identify structured patient/prescriber/contact/identifier elements
  const elemUnion = NCPDP_SIMPLE_RULES.map((r) => r.tag).join("|");
  const elemRegex = new RegExp(
    `<(?:([A-Za-z0-9_-]+):)?(${elemUnion})(?:\\s[^>]*)?>([^<]+)</(?:\\1:)?\\2>`,
    "g",
  );
  for (let m = elemRegex.exec(input); m !== null; m = elemRegex.exec(input)) {
    const tagName = m[2] ?? "";
    const inner = m[3] ?? "";
    const trimmed = inner.trim();
    if (isPlaceholderValue(trimmed)) continue;

    // Preserve `<Suffix>` if it belongs to `<ClinicalStatus>` or something outside a name/person context
    if (
      tagName === "Suffix" &&
      !isInsideSection(input, m.index, "Name") &&
      !isInsideSection(input, m.index, "Patient") &&
      !isInsideSection(input, m.index, "HumanPatient")
    ) {
      continue;
    }

    const spec = NCPDP_SIMPLE_RULE_MAP.get(tagName);
    if (!spec) continue;

    const inPrescriber = isInsideSection(input, m.index, "Prescriber");
    const category =
      inPrescriber && spec.prescriberCategory ? spec.prescriberCategory : spec.category;
    const severity =
      inPrescriber && spec.prescriberSeverity ? spec.prescriberSeverity : spec.severity;

    const replacement =
      spec.isZip && (mode === "redact" || mode === "date-shift")
        ? generalizeHipaaZip(trimmed)
        : vault.getToken(category, trimmed, mode);
    if (replacement === trimmed) continue;

    const innerStart = m.index + m[0].indexOf(">") + 1;
    const trimmedOffset = inner.indexOf(trimmed);
    addNonOverlappingSpan(spans, {
      start: innerStart + trimmedOffset,
      end: innerStart + trimmedOffset + trimmed.length,
      replacement,
      ruleId: spec.ruleId,
      ruleName: spec.ruleName,
      category,
      severity,
      regulationRef: spec.regulationRef,
      value: trimmed,
      fieldPath: `Message.${tagName}`,
    });
  }

  // 3. Scrub PHI inside `<SigText>`, `<Note>`, and `<Comments>` free-text clinical instructions
  const textTagRegex =
    /<(?:([A-Za-z0-9_-]+):)?(SigText|Note|Comments)\b([^>]*)>([\s\S]*?)<\/(?:\1:)?\2>/g;
  for (let m = textTagRegex.exec(input); m !== null; m = textTagRegex.exec(input)) {
    const blockStart = m.index + m[0].indexOf(">") + 1;
    const body = m[4] ?? "";
    const subRe = /([^<>]+)/g;
    for (let sm = subRe.exec(body); sm !== null; sm = subRe.exec(body)) {
      const segText = sm[1] ?? "";
      if (!segText.trim()) continue;
      const segAbsStart = blockStart + sm.index;

      for (const phrase of patientPhrases) {
        const pRe = new RegExp(`\\b${escapeRegExpLiteral(phrase)}\\b`, "gi");
        for (let pm = pRe.exec(segText); pm !== null; pm = pRe.exec(segText)) {
          const val = pm[0];
          const absStart = segAbsStart + pm.index;
          const absEnd = absStart + val.length;
          if (spans.some((s) => absStart < s.end && absEnd > s.start)) continue;
          const replacement = vault.getToken("PATIENT_NAME", val, mode);
          addNonOverlappingSpan(spans, {
            start: absStart,
            end: absEnd,
            replacement,
            ruleId: "ncpdp-sig-patient-name",
            ruleName: "NCPDP SCRIPT <SigText> Patient Name",
            category: "PATIENT_NAME",
            severity: "critical",
            regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
            value: val,
            fieldPath: `Message.${m[2] ?? "SigText"}`,
          });
        }
      }

      const detected = scanAndDeidentifyText(
        segText,
        { profile, mode, vault, shiftDays, referenceYear, capAgeOver89 },
        `Message.${m[2] ?? "SigText"}`,
      );
      for (const f of detected.findings) {
        const absStart = segAbsStart + f.start;
        const absEnd = segAbsStart + f.end;
        if (spans.some((s) => absStart < s.end && absEnd > s.start)) continue;
        addNonOverlappingSpan(spans, {
          start: absStart,
          end: absEnd,
          replacement: f.replacement ?? vault.getToken(f.category, f.maskedValue, mode),
          ruleId: f.ruleId,
          ruleName: f.ruleName,
          category: f.category,
          severity: f.severity,
          regulationRef: f.regulationRef,
          value: segText.slice(f.start, f.end),
          fieldPath: f.fieldPath ?? `Message.${m[2] ?? "SigText"}`,
        });
      }
    }
  }

  spans.sort((a, b) => a.start - b.start);

  const findings: PhiFinding[] = [];
  const parts: string[] = [];
  let cursor = 0;

  for (const sp of spans) {
    parts.push(input.slice(cursor, sp.start));
    parts.push(sp.replacement);
    cursor = sp.end;
    const { line, column } = getLineAndColumn(input, sp.start);
    findings.push({
      ruleId: sp.ruleId,
      ruleName: sp.ruleName,
      category: sp.category,
      severity: sp.severity,
      regulationRef: sp.regulationRef,
      line,
      column,
      start: sp.start,
      end: sp.end,
      maskedValue: maskPhiValue(sp.value),
      replacement: sp.replacement,
      fieldPath: sp.fieldPath,
    });
  }

  parts.push(input.slice(cursor));
  return {
    output: parts.join(""),
    findings,
  };
}
