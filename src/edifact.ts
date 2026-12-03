import { deriveShiftDays, shiftCompactDate } from "./date-shift.js";
import { getLineAndColumn, maskPhiValue, scanAndDeidentifyText } from "./detectors.js";
import type {
  DeidentifyMode,
  JurisdictionProfile,
  PhiCategory,
  PhiFinding,
  Severity,
} from "./types.js";
import type { TokenVault } from "./vault.js";

export interface EdifactProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface EdifactDelimiters {
  componentSep: string;
  elementSep: string;
  decimalMark: string;
  releaseChar: string;
  segmentTerminator: string;
  hasUna: boolean;
  bodyStartOffset: number;
}

interface EdifactContext {
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  vault: TokenVault;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  findings: PhiFinding[];
  source: string;
  sensitiveTokens: Set<string>;
}

const REG_REF = "HIPAA §164.514(b) / UN/EDIFACT Healthcare EDI (MEDRPT/MEDREQ/MEDPID)";

const PRESERVED_CLINICAL_SEGMENTS = new Set([
  "UNH",
  "BGM",
  "CIN",
  "LAB",
  "CLI",
  "VAL",
  "QTY",
  "MEA",
  "SPC",
  "PAS",
  "UNT",
  "UNZ",
]);

const PATIENT_PARTY_QUALIFIERS = new Set(["PAT", "PA", "SUB", "INS", "DEP"]);
const PRACTITIONER_PARTY_QUALIFIERS = new Set(["DOC", "ATT", "PHY", "REF", "CON", "OP"]);
const SENSITIVE_RFF_QUALIFIERS = new Set([
  "SS",
  "SSN",
  "MRN",
  "PAT",
  "NHI",
  "PPN",
  "DL",
  "BHYT",
  "CCCD",
]);

function parseEdifactDelimiters(input: string): EdifactDelimiters {
  const leadingWs = input.length - input.trimStart().length;
  const trimmed = input.slice(leadingWs);
  if (trimmed.startsWith("UNA") && trimmed.length >= 9) {
    return {
      componentSep: trimmed[3] ?? ":",
      elementSep: trimmed[4] ?? "+",
      decimalMark: trimmed[5] ?? ".",
      releaseChar: trimmed[6] ?? "?",
      segmentTerminator: trimmed[8] ?? "'",
      hasUna: true,
      bodyStartOffset: leadingWs + 9,
    };
  }
  return {
    componentSep: ":",
    elementSep: "+",
    decimalMark: ".",
    releaseChar: "?",
    segmentTerminator: "'",
    hasUna: false,
    bodyStartOffset: leadingWs,
  };
}

function splitEscaped(value: string, sep: string, releaseChar: string): string[] {
  const parts: string[] = [];
  let current = "";
  for (let i = 0; i < value.length; i++) {
    const ch = value[i] ?? "";
    if (ch === releaseChar && i + 1 < value.length) {
      current += ch + (value[i + 1] ?? "");
      i += 1;
      continue;
    }
    if (ch === sep) {
      parts.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts;
}

function unescapeEdifactText(value: string, releaseChar: string): string {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    const ch = value[i] ?? "";
    if (ch === releaseChar && i + 1 < value.length) {
      out += value[i + 1] ?? "";
      i += 1;
      continue;
    }
    out += ch;
  }
  return out;
}

function splitEdifactSegments(
  body: string,
  delims: EdifactDelimiters,
  baseOffset: number,
): Array<{ raw: string; suffix: string; startOffset: number }> {
  const segments: Array<{ raw: string; suffix: string; startOffset: number }> = [];
  let segStart = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i] ?? "";
    if (ch === delims.releaseChar && i + 1 < body.length) {
      i += 1;
      continue;
    }
    if (ch === delims.segmentTerminator) {
      const raw = body.slice(segStart, i);
      let wsEnd = i + 1;
      while (
        wsEnd < body.length &&
        (body[wsEnd] === "\r" || body[wsEnd] === "\n" || body[wsEnd] === " ")
      ) {
        wsEnd += 1;
      }
      segments.push({
        raw,
        suffix: body.slice(i, wsEnd),
        startOffset: baseOffset + segStart,
      });
      segStart = wsEnd;
      i = wsEnd - 1;
    }
  }
  if (segStart < body.length) {
    segments.push({
      raw: body.slice(segStart),
      suffix: "",
      startOffset: baseOffset + segStart,
    });
  }
  return segments;
}

export function isEdifactHealthcare(input: string): boolean {
  const trimmed = input.trimStart();
  if (!trimmed || trimmed.startsWith("<") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return false;
  }
  const delims = parseEdifactDelimiters(trimmed);
  if (!trimmed.includes(delims.segmentTerminator)) {
    return false;
  }
  const body = delims.hasUna ? trimmed.slice(9).trimStart() : trimmed;
  const e = delims.elementSep.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const c = delims.componentSep.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const s = delims.segmentTerminator.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const hasHeader = new RegExp(`^(?:UNB|UNH)${e}`).test(body);
  if (!hasHeader && !delims.hasUna) {
    return false;
  }
  const medMessageRe = new RegExp(
    `(?:^|${s}\\s*)UNH${e}[^${s}]+${e}MED(?:RPT|REQ|PID|PRE|RES|DIS)(?:${c}|${e}|${s})`,
  );
  return medMessageRe.test(trimmed);
}

function addFinding(
  ctx: EdifactContext,
  offset: number,
  params: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    value: string;
    replacement: string;
  },
): void {
  const cleanVal = params.value.trim();
  if (!cleanVal) return;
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
    end: offset + cleanVal.length,
    maskedValue: maskPhiValue(cleanVal),
    replacement: params.replacement,
  });
}

function isAlreadyMasked(value: string): boolean {
  const trimmed = value.trim();
  return /^\[(?:REDACTED_[A-Z0-9_]+|[A-Z_]+_[A-Za-z0-9]+)\]$/.test(trimmed);
}

function transformField(
  ctx: EdifactContext,
  category: PhiCategory,
  value: string,
  offset: number,
  ruleId: string,
  ruleName: string,
  severity: Severity,
): string {
  const clean = value.trim();
  if (!clean || isAlreadyMasked(clean)) return value;
  const replacement = ctx.vault.getToken(category, clean, ctx.mode);
  addFinding(ctx, offset, {
    ruleId,
    ruleName,
    category,
    severity,
    value: clean,
    replacement,
  });
  return replacement;
}

function handleEdifactDate(
  ctx: EdifactContext,
  rawDate: string,
  offset: number,
  isBirthDate: boolean,
): string {
  const digitsOnly = rawDate.replace(/\D/g, "");
  if (digitsOnly.length < 6 || isAlreadyMasked(rawDate)) return rawDate;
  if (isBirthDate && digitsOnly === "19000101") return rawDate;

  const year = Number.parseInt(digitsOnly.slice(0, 4), 10);
  if (Number.isFinite(year) && isBirthDate && ctx.capAgeOver89 && ctx.referenceYear - year > 89) {
    const capped = ctx.mode === "redact" ? "[REDACTED_AGE_OVER_89]" : "19000101";
    addFinding(ctx, offset, {
      ruleId: "edifact-age-over-89",
      ruleName: "UN/EDIFACT Patient DOB Age > 89 (Safe Harbor Cap)",
      category: "DOB",
      severity: "critical",
      value: rawDate,
      replacement: capped,
    });
    return capped;
  }

  const category: PhiCategory = isBirthDate ? "DOB" : "DATE";
  if (ctx.mode === "date-shift") {
    const base8 = digitsOnly.length >= 8 ? digitsOnly.slice(0, 8) : `${digitsOnly.slice(0, 6)}15`;
    const shifted8 = shiftCompactDate(
      base8,
      {
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.referenceYear,
        capAgeOver89: ctx.capAgeOver89,
      },
      isBirthDate,
    );
    const replacement =
      digitsOnly.length >= 12
        ? `${shifted8}0000`
        : digitsOnly.length === 6
          ? shifted8.slice(0, 6)
          : shifted8;
    addFinding(ctx, offset, {
      ruleId: isBirthDate ? "edifact-dob" : "edifact-dtm",
      ruleName: isBirthDate ? "UN/EDIFACT Patient Birth Date" : "UN/EDIFACT Clinical Date",
      category,
      severity: isBirthDate ? "critical" : "medium",
      value: rawDate,
      replacement,
    });
    return replacement;
  }

  return transformField(
    ctx,
    category,
    rawDate,
    offset,
    isBirthDate ? "edifact-dob" : "edifact-dtm",
    isBirthDate ? "UN/EDIFACT Patient Birth Date" : "UN/EDIFACT Clinical Date",
    isBirthDate ? "critical" : "medium",
  );
}

function collectSensitiveToken(ctx: EdifactContext, value: string): void {
  const normalized = unescapeEdifactText(value, "?").trim();
  if (normalized.length >= 3 && !isAlreadyMasked(normalized)) {
    ctx.sensitiveTokens.add(normalized);
  }
}

export function processEdifactHealthcare(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: EdifactProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const subjectId = options.subjectId ?? "edifact-subject";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectId);
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const delims = parseEdifactDelimiters(input);
  const unaPrefix = input.slice(0, delims.bodyStartOffset);
  const body = input.slice(delims.bodyStartOffset);
  const segments = splitEdifactSegments(body, delims, delims.bodyStartOffset);

  const ctx: EdifactContext = {
    profile,
    mode,
    vault,
    shiftDays,
    referenceYear,
    capAgeOver89,
    findings: [],
    source: input,
    sensitiveTokens: new Set<string>(),
  };

  // Pass 1: transform structured PHI segments & collect patient names/IDs for FTX cross-field propagation
  const processedSegments = segments.map((seg) => {
    const trimmedSeg = seg.raw.trimStart();
    if (!trimmedSeg)
      return { tag: "", elements: [] as string[], suffix: seg.suffix, offset: seg.startOffset };
    const leadingLen = seg.raw.length - trimmedSeg.length;
    const elements = splitEscaped(trimmedSeg, delims.elementSep, delims.releaseChar);
    const tagPart = elements[0] ?? "";
    const tag = (
      splitEscaped(tagPart, delims.componentSep, delims.releaseChar)[0] ?? ""
    ).toUpperCase();
    const offset = seg.startOffset + leadingLen;

    if (PRESERVED_CLINICAL_SEGMENTS.has(tag)) {
      return { tag, elements, suffix: seg.suffix, offset };
    }

    if (tag === "RFF" && elements[1]) {
      const comps = splitEscaped(elements[1], delims.componentSep, delims.releaseChar);
      const rffQual = (comps[0] ?? "").toUpperCase();
      if (SENSITIVE_RFF_QUALIFIERS.has(rffQual) && comps[1]) {
        collectSensitiveToken(ctx, comps[1]);
        const cat: PhiCategory = rffQual === "SS" || rffQual === "SSN" ? "SSN" : "MRN";
        comps[1] = transformField(
          ctx,
          cat,
          comps[1],
          offset,
          "edifact-rff-id",
          `UN/EDIFACT Sensitive Reference (${rffQual})`,
          "critical",
        );
        elements[1] = comps.join(delims.componentSep);
      }
      return { tag, elements, suffix: seg.suffix, offset };
    }

    if (tag === "DTM" && elements[1]) {
      const comps = splitEscaped(elements[1], delims.componentSep, delims.releaseChar);
      const dtmQual = (comps[0] ?? "").toUpperCase();
      const rawDate = comps[1] ?? "";
      if (rawDate && !isAlreadyMasked(rawDate) && /^\d{6,14}$/.test(rawDate.trim())) {
        const isBirth = dtmQual === "329" || dtmQual === "DOB";
        comps[1] = handleEdifactDate(ctx, rawDate, offset, isBirth);
        elements[1] = comps.join(delims.componentSep);
      }
      return { tag, elements, suffix: seg.suffix, offset };
    }

    if (tag === "PNA") {
      const partyQual = (elements[1] ?? "").toUpperCase();
      const isPatient =
        PATIENT_PARTY_QUALIFIERS.has(partyQual) || !PRACTITIONER_PARTY_QUALIFIERS.has(partyQual);
      const nameCat: PhiCategory = isPatient ? "PATIENT_NAME" : "PRACTITIONER_NAME";
      const severity: Severity = isPatient ? "critical" : "medium";
      if (elements[2]) {
        const idComps = splitEscaped(elements[2], delims.componentSep, delims.releaseChar);
        if (idComps[0]) {
          if (isPatient) collectSensitiveToken(ctx, idComps[0]);
          idComps[0] = transformField(
            ctx,
            isPatient ? "MRN" : "NPI",
            idComps[0],
            offset,
            "edifact-pna-id",
            `UN/EDIFACT ${partyQual} Party ID`,
            severity,
          );
          elements[2] = idComps.join(delims.componentSep);
        }
      }
      for (let idx = 4; idx < elements.length; idx++) {
        const el = elements[idx] ?? "";
        if (!el) continue;
        const comps = splitEscaped(el, delims.componentSep, delims.releaseChar);
        if (idx === 4 && /^\d+$/.test(comps[0] ?? "") && comps.length <= 2) {
          continue;
        }
        let changed = false;
        for (let ci = 0; ci < comps.length; ci++) {
          const val = comps[ci] ?? "";
          if (!val || /^\d+$/.test(val.trim())) continue;
          if (isPatient) collectSensitiveToken(ctx, val);
          comps[ci] = transformField(
            ctx,
            nameCat,
            val,
            offset,
            "edifact-pna-name",
            `UN/EDIFACT ${partyQual} Name Component`,
            severity,
          );
          changed = true;
        }
        if (changed) {
          elements[idx] = comps.join(delims.componentSep);
        }
      }
      return { tag, elements, suffix: seg.suffix, offset };
    }

    if (tag === "ADR") {
      for (let idx = 2; idx < elements.length; idx++) {
        const el = elements[idx] ?? "";
        if (!el) continue;
        const comps = splitEscaped(el, delims.componentSep, delims.releaseChar);
        for (let ci = 0; ci < comps.length; ci++) {
          const val = comps[ci] ?? "";
          if (!val || /^[A-Z]{2}$/.test(val.trim()) || /^\d{1,2}$/.test(val.trim())) continue;
          const isZip = /^\d{5}(?:-\d{4})?$/.test(val.trim());
          comps[ci] = transformField(
            ctx,
            isZip ? "ZIP_POSTAL" : "ADDRESS",
            val,
            offset,
            isZip ? "edifact-adr-zip" : "edifact-adr-line",
            "UN/EDIFACT Patient Address",
            "high",
          );
        }
        elements[idx] = comps.join(delims.componentSep);
      }
      return { tag, elements, suffix: seg.suffix, offset };
    }

    if (tag === "COM" && elements[1]) {
      const groups = elements.slice(1).map((el) => {
        if (!el) return el;
        const comps = splitEscaped(el, delims.componentSep, delims.releaseChar);
        const rawVal = comps[0] ?? "";
        const chan = (comps[1] ?? "").toUpperCase();
        if (rawVal.trim()) {
          const isEmail = chan === "EM" || rawVal.includes("@");
          comps[0] = transformField(
            ctx,
            isEmail ? "EMAIL" : "PHONE",
            rawVal,
            offset,
            isEmail ? "edifact-com-email" : "edifact-com-phone",
            isEmail ? "UN/EDIFACT Contact Email" : "UN/EDIFACT Contact Phone",
            "high",
          );
        }
        return comps.join(delims.componentSep);
      });
      return { tag, elements: [tagPart, ...groups], suffix: seg.suffix, offset };
    }

    if (tag === "NAD") {
      const partyQual = (elements[1] ?? "").toUpperCase();
      const isPatient = PATIENT_PARTY_QUALIFIERS.has(partyQual);
      if (elements[2]) {
        const idComps = splitEscaped(elements[2], delims.componentSep, delims.releaseChar);
        if (idComps[0] && isPatient) {
          collectSensitiveToken(ctx, idComps[0]);
          idComps[0] = transformField(
            ctx,
            "MRN",
            idComps[0],
            offset,
            "edifact-nad-id",
            "UN/EDIFACT NAD Party ID",
            "critical",
          );
          elements[2] = idComps.join(delims.componentSep);
        }
      }
      for (const idx of [3, 4, 5, 6, 8]) {
        const el = elements[idx];
        if (!el || /^[A-Z]{2}$/.test(el.trim())) continue;
        if (!isPatient && idx === 4 && !/\d/.test(el)) continue;
        const comps = splitEscaped(el, delims.componentSep, delims.releaseChar);
        for (let ci = 0; ci < comps.length; ci++) {
          const val = comps[ci] ?? "";
          if (!val) continue;
          if (idx === 4 && isPatient) collectSensitiveToken(ctx, val);
          const cat: PhiCategory =
            idx === 8
              ? "ZIP_POSTAL"
              : idx <= 4
                ? isPatient
                  ? "PATIENT_NAME"
                  : "FACILITY_NAME"
                : "ADDRESS";
          comps[ci] = transformField(
            ctx,
            cat,
            val,
            offset,
            `edifact-nad-${idx}`,
            `UN/EDIFACT NAD Field (${partyQual})`,
            isPatient ? "high" : "medium",
          );
        }
        elements[idx] = comps.join(delims.componentSep);
      }
      return { tag, elements, suffix: seg.suffix, offset };
    }

    return { tag, elements, suffix: seg.suffix, offset };
  });

  // Pass 2: scrub FTX free text using inline detectors + collected patient name/ID tokens
  const sortedTokens = [...ctx.sensitiveTokens].sort((a, b) => b.length - a.length);
  const finalBody = processedSegments
    .map((seg) => {
      if (seg.elements.length === 0) return seg.suffix;
      if (seg.tag === "FTX") {
        for (let idx = 3; idx < seg.elements.length; idx++) {
          const el = seg.elements[idx];
          if (!el) continue;
          const comps = splitEscaped(el, delims.componentSep, delims.releaseChar);
          for (let ci = 0; ci < comps.length; ci++) {
            const rawComp = comps[ci] ?? "";
            if (!rawComp.trim()) continue;
            const unescaped = unescapeEdifactText(rawComp, delims.releaseChar);
            const textRes = scanAndDeidentifyText(unescaped, {
              profile,
              mode,
              vault,
              shiftDays,
              referenceYear,
              capAgeOver89,
            });
            let updated = textRes.output;
            for (const f of textRes.findings) {
              ctx.findings.push({
                ...f,
                ruleId: `edifact-ftx-${f.ruleId}`,
                ruleName: `${f.ruleName} (EDIFACT FTX)`,
              });
            }
            for (const tok of sortedTokens) {
              const escapedTok = tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
              const re = new RegExp(`(?<![A-Za-z0-9])${escapedTok}(?![A-Za-z0-9])`, "gi");
              if (re.test(updated)) {
                const tokMask = vault.getToken("PATIENT_NAME", tok, mode);
                updated = updated.replace(re, tokMask);
                addFinding(ctx, seg.offset, {
                  ruleId: "edifact-cross-field-propagation",
                  ruleName: "UN/EDIFACT Cross-Field PII Propagation (FTX)",
                  category: "PATIENT_NAME",
                  severity: "high",
                  value: tok,
                  replacement: tokMask,
                });
              }
            }
            comps[ci] = updated;
          }
          seg.elements[idx] = comps.join(delims.componentSep);
        }
      }
      return `${seg.elements.join(delims.elementSep)}${seg.suffix}`;
    })
    .join("");

  return {
    output: `${unaPrefix}${finalBody}`,
    findings: ctx.findings,
  };
}

export const SAMPLE_EDIFACT_MEDRPT = [
  "UNA:+.? '",
  "UNB+UNOC:3+SYNLAB_EU:14+CLINIC_NORTH:14+250314:0930+EDIRPT00981'",
  "UNH+MSG0001+MEDRPT:D:01B:UN:HIM001'",
  "BGM+LRN:::Laboratory Report+RPT-2025-8841+9'",
  "DTM+137:20250314:102'",
  "RFF+TN:SPEC-992140'",
  "PNA+PAT+EU-PAT-193402:::MRN++Vance+Elena++Ms'",
  "DTM+329:19340512:102'",
  "PDI+2'",
  "ADR++1:742 Evergreen Terrace:Cambridge:MA:02139:US'",
  "COM+elena.vance@clinicmail.org:EM+617-555-0194:TE'",
  "RFF+MRN:EU-PAT-193402'",
  "PNA+DOC+NPI-1234567893:::NPI++Harbor+Marcus++Dr'",
  "LAB+1+LOINC:718-7:Hemoglobin'",
  "VAL+13.4+g/dL'",
  "CIN+DEF+ICD10:D50.9:Iron deficiency anemia'",
  "FTX+RIT+++Patient Elena Vance (MRN EU-PAT-193402) advised follow-up call at 617-555-0194.'",
  "UNT+16+MSG0001'",
  "UNZ+1+EDIRPT00981'",
].join("\n");
