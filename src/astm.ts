import { generalizeHipaaZip } from "./checksums.js";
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

function stripAstmFramePrefix(line: string): string {
  if (line.charCodeAt(0) === 2) {
    const rest = line.slice(1);
    return /^[0-7]/.test(rest) ? rest.slice(1) : rest;
  }
  return line;
}

const RE_LINE_RECORD = /^([HPORCLM])(?:\|(.*))?$/;
const RE_SENSITIVE_ID_OR_DATE = /^\[[A-Z0-9_]+\]$/;
const RE_TIMESTAMP_DATE = /^(\d{4})(\d{2})(\d{2})(\d{0,6})$/;
const RE_YEAR_ONLY = /^\d{4}$/;
const RE_US_ZIP = /^\d{5}(?:-\d{4})?$/;

export function isAstmLis2(input: string): boolean {
  const trimmed = stripAstmFramePrefix(input.trimStart());
  if (!trimmed || trimmed.startsWith("MSH|")) {
    return false;
  }
  if (!trimmed.startsWith("H|")) {
    return false;
  }
  const lines = trimmed.split(/\r\n|\r|\n/);
  for (let i = 1; i < lines.length; i++) {
    const body = stripAstmFramePrefix(lines[i] ?? "");
    if (/^[PORCL]\|/.test(body)) {
      return true;
    }
  }
  return false;
}

interface AstmContext {
  input: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  secret: string;
  vault: TokenVault;
  shiftDays: number;
  refYear: number;
  cap89: boolean;
  componentSep: string;
  repeatSep: string;
  findings: PhiFinding[];
  patientNameTokens: string[];
}

function recordFinding(
  ctx: AstmContext,
  offset: number,
  rawValue: string,
  replacement: string,
  ruleId: string,
  ruleName: string,
  category: PhiCategory,
  severity: Severity,
  regulationRef: string,
  fieldPath: string,
): void {
  const { line, column } = getLineAndColumn(ctx.input, offset);
  ctx.findings.push({
    ruleId,
    ruleName,
    category,
    severity,
    regulationRef,
    line,
    column,
    start: offset,
    end: offset + rawValue.length,
    maskedValue: maskPhiValue(rawValue),
    replacement,
    fieldPath,
  });
}

function isSentinel(value: string): boolean {
  const t = value.trim();
  if (!t) return true;
  if (RE_SENSITIVE_ID_OR_DATE.test(t)) return true;
  if (/^\d{4}$/.test(t)) return true;
  return false;
}

function transformFieldToken(
  ctx: AstmContext,
  value: string,
  offset: number,
  category: PhiCategory,
  severity: Severity,
  ruleId: string,
  ruleName: string,
  regulationRef: string,
  fieldPath: string,
): string {
  if (!value.trim() || isSentinel(value)) {
    return value;
  }
  const replacement = ctx.vault.getToken(category, value, ctx.mode);
  recordFinding(
    ctx,
    offset,
    value,
    replacement,
    ruleId,
    ruleName,
    category,
    severity,
    regulationRef,
    fieldPath,
  );
  return replacement;
}

function transformTimestamp(
  ctx: AstmContext,
  value: string,
  offset: number,
  fieldPath: string,
  isBirthDate = false,
): string {
  const trimmed = value.trim();
  if (!trimmed || isSentinel(trimmed)) {
    return value;
  }
  if (isBirthDate && ctx.cap89 && trimmed.startsWith("19000101")) {
    return value;
  }
  if (!RE_TIMESTAMP_DATE.test(trimmed)) {
    return value;
  }

  let replacement: string;
  if (ctx.mode === "redact") {
    if (isBirthDate) {
      const year = Number(trimmed.slice(0, 4));
      replacement = ctx.cap89 && ctx.refYear - year > 89 ? "19000101" : "[REDACTED_DOB]";
    } else {
      replacement = trimmed.slice(0, 4);
    }
  } else {
    replacement = shiftCompactDate(
      trimmed,
      {
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.refYear,
        capAgeOver89: ctx.cap89,
      },
      isBirthDate,
    );
  }

  recordFinding(
    ctx,
    offset,
    trimmed,
    replacement,
    isBirthDate ? "astm-patient-dob" : "astm-clinical-datetime",
    isBirthDate ? "ASTM P-8 Patient Birthdate" : `ASTM ${fieldPath} Date/Time`,
    isBirthDate ? "DOB" : "DATE",
    isBirthDate ? "high" : "medium",
    "45 CFR §164.514(b)(2)(i)(C)",
    fieldPath,
  );
  return replacement;
}

function generalizeOrRedactZip(zip: string, mode: DeidentifyMode): string {
  return mode === "redact" ? "[REDACTED_ZIP]" : generalizeHipaaZip(zip);
}

function transformPatientAddress(ctx: AstmContext, raw: string, offset: number): string {
  if (!raw.trim() || isSentinel(raw)) {
    return raw;
  }
  const parts = raw.split(ctx.componentSep);
  if (parts.length <= 1) {
    const trimmed = raw.trim();
    if (RE_US_ZIP.test(trimmed)) {
      if (trimmed === "00000" || /^\d{3}00$/.test(trimmed)) {
        return raw;
      }
      const genZip = generalizeOrRedactZip(trimmed, ctx.mode);
      if (genZip !== trimmed) {
        recordFinding(
          ctx,
          offset,
          raw,
          genZip,
          "astm-patient-zip",
          "ASTM P-11 Postal Code",
          "ZIP_POSTAL",
          "medium",
          "45 CFR §164.514(b)(2)(i)(B)",
          "P-11",
        );
      }
      return genZip;
    }
    return transformFieldToken(
      ctx,
      raw,
      offset,
      "ADDRESS",
      "high",
      "astm-patient-address",
      "ASTM P-11 Patient Address",
      "45 CFR §164.514(b)(2)(i)(B)",
      "P-11",
    );
  }

  // Standard ASTM P-11 components: Street ^ Apt ^ City ^ State ^ ZIP ^ Country
  const outParts = [...parts];
  let cursor = offset;
  for (let idx = 0; idx < parts.length; idx++) {
    const part = parts[idx] ?? "";
    const trimmed = part.trim();
    if (trimmed && !isSentinel(trimmed)) {
      if (idx === 0 || idx === 1 || idx === 2) {
        const rep = ctx.vault.getToken("ADDRESS", trimmed, ctx.mode);
        recordFinding(
          ctx,
          cursor,
          trimmed,
          rep,
          "astm-patient-address",
          "ASTM P-11 Street / City Component",
          "ADDRESS",
          "high",
          "45 CFR §164.514(b)(2)(i)(B)",
          `P-11.${idx + 1}`,
        );
        outParts[idx] = rep;
      } else if (idx === 4 && RE_US_ZIP.test(trimmed)) {
        const alreadySafe =
          trimmed === "00000" || /^\d{3}00$/.test(trimmed) || /^\d{3}$/.test(trimmed);
        if (!alreadySafe) {
          const genZip = generalizeOrRedactZip(trimmed, ctx.mode);
          if (genZip !== trimmed) {
            recordFinding(
              ctx,
              cursor,
              trimmed,
              genZip,
              "astm-patient-zip",
              "ASTM P-11 Postal Code",
              "ZIP_POSTAL",
              "medium",
              "45 CFR §164.514(b)(2)(i)(B)",
              "P-11.5",
            );
            outParts[idx] = genZip;
          }
        }
      }
    }
    cursor += part.length + ctx.componentSep.length;
  }

  return outParts.join(ctx.componentSep);
}

function processLine(ctx: AstmContext, line: string, lineOffset: number): string {
  const unframed = stripAstmFramePrefix(line);
  const m = unframed.match(RE_LINE_RECORD);
  if (!m) {
    return line;
  }

  const recordType = m[1] ?? "";
  const hasFields = line.includes("|");
  if (!hasFields) {
    return line;
  }

  const pipeIdx = line.indexOf("|");
  const prefix = line.slice(0, pipeIdx + 1);
  const rest = line.slice(pipeIdx + 1);
  const fields = rest.split("|");

  // Track exact field character offsets (1-based ASTM field index = array index + 2)
  const offsets: number[] = [];
  let cursor = lineOffset + prefix.length;
  for (const f of fields) {
    offsets.push(cursor);
    cursor += f.length + 1;
  }

  const getF = (fieldNum: number): { value: string; offset: number; idx: number } => {
    const idx = fieldNum - 2;
    return {
      value: idx >= 0 && idx < fields.length ? (fields[idx] ?? "") : "",
      offset: idx >= 0 && idx < offsets.length ? (offsets[idx] ?? lineOffset) : lineOffset,
      idx,
    };
  };

  const setF = (fieldNum: number, val: string): void => {
    const idx = fieldNum - 2;
    if (idx >= 0 && idx < fields.length) {
      fields[idx] = val;
    }
  };

  if (recordType === "H") {
    const h2 = getF(2).value;
    if (h2.length >= 2) {
      ctx.repeatSep = h2[0] ?? "\\";
      ctx.componentSep = h2[1] ?? "^";
    }
    const pwd = getF(4);
    if (pwd.value.trim()) {
      setF(
        4,
        transformFieldToken(
          ctx,
          pwd.value,
          pwd.offset,
          "ACCOUNT",
          "high",
          "astm-header-password",
          "ASTM H-4 Access Password",
          "45 CFR §164.514(b)(2)(i)(R)",
          "H-4",
        ),
      );
    }
    const senderAddr = getF(6);
    if (senderAddr.value.trim()) {
      setF(
        6,
        transformFieldToken(
          ctx,
          senderAddr.value,
          senderAddr.offset,
          "FACILITY_NAME",
          "medium",
          "astm-header-address",
          "ASTM H-6 Sender Address",
          "45 CFR §164.514(b)(2)(i)(B)",
          "H-6",
        ),
      );
    }
    const senderTel = getF(8);
    if (senderTel.value.trim()) {
      setF(
        8,
        transformFieldToken(
          ctx,
          senderTel.value,
          senderTel.offset,
          "PHONE",
          "high",
          "astm-header-phone",
          "ASTM H-8 Sender Telephone",
          "45 CFR §164.514(b)(2)(i)(D)",
          "H-8",
        ),
      );
    }
    const msgDt = getF(14);
    if (msgDt.value.trim()) {
      setF(14, transformTimestamp(ctx, msgDt.value, msgDt.offset, "H-14", false));
    }
  } else if (recordType === "P") {
    const practiceId = getF(3);
    if (practiceId.value.trim()) {
      setF(
        3,
        transformFieldToken(
          ctx,
          practiceId.value,
          practiceId.offset,
          "MRN",
          "critical",
          "astm-practice-patient-id",
          "ASTM P-3 Practice Patient ID",
          "45 CFR §164.514(b)(2)(i)(H)",
          "P-3",
        ),
      );
    }
    const labId = getF(4);
    if (labId.value.trim()) {
      setF(
        4,
        transformFieldToken(
          ctx,
          labId.value,
          labId.offset,
          "MRN",
          "critical",
          "astm-lab-patient-id",
          "ASTM P-4 Laboratory Patient ID",
          "45 CFR §164.514(b)(2)(i)(H)",
          "P-4",
        ),
      );
    }
    const id3 = getF(5);
    if (id3.value.trim()) {
      setF(
        5,
        transformFieldToken(
          ctx,
          id3.value,
          id3.offset,
          "SSN",
          "critical",
          "astm-patient-id3",
          "ASTM P-5 Patient Secondary ID",
          "45 CFR §164.514(b)(2)(i)(G)",
          "P-5",
        ),
      );
    }
    const patName = getF(6);
    if (patName.value.trim()) {
      for (const np of patName.value.split(ctx.componentSep)) {
        const cleanedPart = np.trim();
        if (cleanedPart.length >= 2 && !isSentinel(cleanedPart)) {
          ctx.patientNameTokens.push(cleanedPart);
        }
      }
      setF(
        6,
        transformFieldToken(
          ctx,
          patName.value,
          patName.offset,
          "PATIENT_NAME",
          "critical",
          "astm-patient-name",
          "ASTM P-6 Patient Name",
          "45 CFR §164.514(b)(2)(i)(A)",
          "P-6",
        ),
      );
    }
    const maiden = getF(7);
    if (maiden.value.trim()) {
      setF(
        7,
        transformFieldToken(
          ctx,
          maiden.value,
          maiden.offset,
          "PATIENT_NAME",
          "high",
          "astm-mothers-maiden-name",
          "ASTM P-7 Mother's Maiden Name",
          "45 CFR §164.514(b)(2)(i)(A)",
          "P-7",
        ),
      );
    }
    const dob = getF(8);
    if (dob.value.trim() && !RE_YEAR_ONLY.test(dob.value.trim())) {
      setF(8, transformTimestamp(ctx, dob.value, dob.offset, "P-8", true));
    }
    const addr = getF(11);
    if (addr.value.trim()) {
      setF(11, transformPatientAddress(ctx, addr.value, addr.offset));
    }
    const tel = getF(13);
    if (tel.value.trim()) {
      setF(
        13,
        transformFieldToken(
          ctx,
          tel.value,
          tel.offset,
          "PHONE",
          "high",
          "astm-patient-phone",
          "ASTM P-13 Patient Telephone",
          "45 CFR §164.514(b)(2)(i)(D)",
          "P-13",
        ),
      );
    }
    const attending = getF(14);
    if (attending.value.trim()) {
      setF(
        14,
        transformFieldToken(
          ctx,
          attending.value,
          attending.offset,
          "PRACTITIONER_NAME",
          "medium",
          "astm-attending-physician",
          "ASTM P-14 Attending Physician",
          "45 CFR §164.514(b)(2)(i)(R)",
          "P-14",
        ),
      );
    }
  } else if (recordType === "O") {
    const specId = getF(3);
    if (specId.value.trim()) {
      setF(
        3,
        transformFieldToken(
          ctx,
          specId.value,
          specId.offset,
          "ACCOUNT",
          "high",
          "astm-specimen-id",
          "ASTM O-3 Specimen ID",
          "45 CFR §164.514(b)(2)(i)(R)",
          "O-3",
        ),
      );
    }
    const instSpecId = getF(4);
    if (instSpecId.value.trim()) {
      setF(
        4,
        transformFieldToken(
          ctx,
          instSpecId.value,
          instSpecId.offset,
          "ACCOUNT",
          "medium",
          "astm-instrument-specimen-id",
          "ASTM O-4 Instrument Specimen ID",
          "45 CFR §164.514(b)(2)(i)(R)",
          "O-4",
        ),
      );
    }
    for (const dtField of [7, 8, 15]) {
      const f = getF(dtField);
      if (f.value.trim()) {
        setF(dtField, transformTimestamp(ctx, f.value, f.offset, `O-${dtField}`, false));
      }
    }
    const collector = getF(11);
    if (collector.value.trim()) {
      setF(
        11,
        transformFieldToken(
          ctx,
          collector.value,
          collector.offset,
          "PRACTITIONER_NAME",
          "medium",
          "astm-collector-id",
          "ASTM O-11 Collector ID",
          "45 CFR §164.514(b)(2)(i)(R)",
          "O-11",
        ),
      );
    }
    const ordPhys = getF(17);
    if (ordPhys.value.trim()) {
      setF(
        17,
        transformFieldToken(
          ctx,
          ordPhys.value,
          ordPhys.offset,
          "PRACTITIONER_NAME",
          "medium",
          "astm-ordering-physician",
          "ASTM O-17 Ordering Physician",
          "45 CFR §164.514(b)(2)(i)(R)",
          "O-17",
        ),
      );
    }
    const callbackPhone = getF(18);
    if (callbackPhone.value.trim()) {
      setF(
        18,
        transformFieldToken(
          ctx,
          callbackPhone.value,
          callbackPhone.offset,
          "PHONE",
          "high",
          "astm-callback-phone",
          "ASTM O-18 Callback Telephone",
          "45 CFR §164.514(b)(2)(i)(D)",
          "O-18",
        ),
      );
    }
  } else if (recordType === "R") {
    const operatorId = getF(11);
    if (operatorId.value.trim()) {
      setF(
        11,
        transformFieldToken(
          ctx,
          operatorId.value,
          operatorId.offset,
          "PRACTITIONER_NAME",
          "low",
          "astm-operator-id",
          "ASTM R-11 Operator Identification",
          "45 CFR §164.514(b)(2)(i)(R)",
          "R-11",
        ),
      );
    }
    for (const dtField of [12, 13]) {
      const f = getF(dtField);
      if (f.value.trim()) {
        setF(dtField, transformTimestamp(ctx, f.value, f.offset, `R-${dtField}`, false));
      }
    }
  } else if (recordType === "C") {
    const commentText = getF(4);
    if (commentText.value.trim()) {
      let commentOut = commentText.value;
      const textRes = scanAndDeidentifyText(commentOut, {
        profile: ctx.profile,
        mode: ctx.mode,
        vault: ctx.vault,
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.refYear,
        capAgeOver89: ctx.cap89,
      });
      if (textRes.findings.length > 0) {
        commentOut = textRes.output;
        for (const f of textRes.findings) {
          const absOffset = commentText.offset + f.start;
          const { line: ln, column: col } = getLineAndColumn(ctx.input, absOffset);
          ctx.findings.push({
            ...f,
            line: ln,
            column: col,
            start: absOffset,
            end: absOffset + (f.end - f.start),
            fieldPath: "C-4",
          });
        }
      }
      for (const token of ctx.patientNameTokens) {
        const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const reToken = new RegExp(`\\b${escaped}\\b`, "gi");
        for (;;) {
          const hit = reToken.exec(commentOut);
          if (!hit) break;
          const matched = hit[0] ?? "";
          const rep = ctx.vault.getToken("PATIENT_NAME", matched, ctx.mode);
          const before = commentOut.slice(0, hit.index);
          const after = commentOut.slice(hit.index + matched.length);
          commentOut = `${before}${rep}${after}`;
          reToken.lastIndex = hit.index + rep.length;
          recordFinding(
            ctx,
            commentText.offset + hit.index,
            matched,
            rep,
            "astm-comment-patient-name",
            "ASTM C-4 Patient Name Mention",
            "PATIENT_NAME",
            "critical",
            "45 CFR §164.514(b)(2)(i)(A)",
            "C-4",
          );
        }
      }
      if (commentOut !== commentText.value) {
        setF(4, commentOut);
      }
    }
  }

  return `${prefix}${fields.join("|")}`;
}

export function processAstmLis2(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options?: {
    subjectId?: string;
    shiftDays?: number;
    referenceYear?: number;
    capAgeOver89?: boolean;
  },
): { output: string; findings: PhiFinding[] } {
  const subjectId = options?.subjectId ?? "default-subject";
  const shiftDays = options?.shiftDays ?? deriveShiftDays(secret, subjectId);
  const refYear = options?.referenceYear ?? new Date().getUTCFullYear();
  const cap89 = options?.capAgeOver89 ?? true;

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const ctx: AstmContext = {
    input,
    profile,
    mode,
    secret,
    vault,
    shiftDays,
    refYear,
    cap89,
    componentSep: "^",
    repeatSep: "\\",
    findings: [],
    patientNameTokens: [],
  };

  // Preserve original record line separators (\r\n, \r, or \n)
  const parts = input.split(/(\r\n|\r|\n)/);
  const outParts: string[] = [];
  let offset = 0;

  for (let i = 0; i < parts.length; i++) {
    const part = parts[i] ?? "";
    if (i % 2 === 1) {
      outParts.push(part);
      offset += part.length;
    } else {
      outParts.push(processLine(ctx, part, offset));
      offset += part.length;
    }
  }

  return {
    output: outParts.join(""),
    findings: ctx.findings,
  };
}
