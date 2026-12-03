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

export interface MgfProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface MgfContext {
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

const REG_REF =
  "HIPAA §164.514(b) / HUPO-PSI Mascot Generic Format (.mgf) Clinical Proteomics De-identification";

function isAlreadyMasked(value: string): boolean {
  const t = value.trim();
  return (
    t === "" ||
    t === "[REDACTED]" ||
    /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(t) ||
    /^\[[A-Z0-9_]+:[a-f0-9]+\]$/i.test(t) ||
    /^90\+$/.test(t) ||
    /^1900(?:-01-01(?:T00:00:00Z?)?|0101)$/.test(t) ||
    /^\/redacted\//i.test(t)
  );
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function addMgfFinding(
  ctx: MgfContext,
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
  const pos = getLineAndColumn(ctx.source, Math.max(0, offset));
  ctx.findings.push({
    ruleId: params.ruleId,
    ruleName: params.ruleName,
    category: params.category,
    severity: params.severity,
    regulationRef: REG_REF,
    maskedValue: maskPhiValue(clean),
    replacement: params.replacement,
    start: Math.max(0, offset),
    end: Math.max(0, offset) + clean.length,
    line: pos.line,
    column: pos.column,
    ...(params.fieldPath ? { fieldPath: params.fieldPath } : {}),
  });
}

function recordSensitiveToken(ctx: MgfContext, value: string, splitWords = true): void {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length < 3 || isAlreadyMasked(trimmed)) return;
  ctx.sensitiveTokens.add(trimmed);
  if (!splitWords) return;
  for (const part of trimmed.split(/[\s,;()]+/)) {
    const clean = part.trim();
    if (
      clean.length >= 4 &&
      /[A-Za-z]/.test(clean) &&
      !/^(?:dr|mr|ms|mrs|prof|core|lab|clinic|center|hospital|institute|general|proteomics|precision)$/i.test(
        clean,
      )
    ) {
      ctx.sensitiveTokens.add(clean);
    }
  }
}

function maskStructuredDate(ctx: MgfContext, raw: string, isDob: boolean): string {
  const shiftCfg = {
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  };
  const isoMatch = raw.match(/^(\d{4}-\d{2}-\d{2})(T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)?$/);
  if (isoMatch?.[1]) {
    if (ctx.mode === "date-shift") {
      const shifted = shiftIsoDate(isoMatch[1], shiftCfg, isDob);
      return `${shifted}${isoMatch[2] ? "T00:00:00" : ""}`;
    }
    if (isDob) return "1900-01-01";
    return isoMatch[2] ? "1900-01-01T00:00:00" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  const compact = raw.match(/^(\d{4})(\d{2})(\d{2})$/);
  if (compact) {
    if (ctx.mode === "date-shift") {
      return shiftCompactDate(compact[0], shiftCfg, isDob);
    }
    return isDob ? "19000101" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  return ctx.vault.getToken("DATE", raw, ctx.mode);
}

function scrubLocalPathsInText(text: string): { next: string; replaced: boolean } {
  let replaced = false;
  const next = text.replace(
    /(?:file:\/\/\/|[A-Za-z]:\\|\/(?:Users|home|var|data|Volumes|mnt)\/)[^\s,;'"()<>]+/gi,
    (match) => {
      if (/^\/redacted\//i.test(match)) return match;
      replaced = true;
      const parts = match
        .replace(/^file:\/\//i, "")
        .split(/[\\/]+/)
        .filter(Boolean);
      const basename = parts[parts.length - 1] ?? "spectrum.raw";
      return `/redacted/${basename}`;
    },
  );
  return { next, replaced };
}

/**
 * Checks whether input text is a HUPO-PSI Mascot Generic Format (.mgf) LC-MS/MS peak list.
 */
export function isMgfText(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed || trimmed.startsWith("<") || trimmed.startsWith("{")) return false;
  return (
    /(?:^|\n)\s*BEGIN IONS\b/i.test(trimmed) &&
    /(?:^|\n)\s*END IONS\b/i.test(trimmed) &&
    (/(?:^|\n)\s*PEPMASS=/i.test(trimmed) || /(?:^|\n)\s*TITLE=/i.test(trimmed))
  );
}

/**
 * Scans and de-identifies HUPO-PSI MGF (.mgf) peak-list headers, comments, and TITLE paths while preserving PEPMASS, CHARGE, RTINSECONDS, and numeric m/z-intensity peaks.
 */
export function processMgf(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: MgfProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const ctx: MgfContext = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays: options.shiftDays ?? deriveShiftDays(options.subjectId ?? "mgf-subject", secret),
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? true,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  const lines = input.split(/\r?\n/);
  const metadataLines = new Set<number>();
  let offset = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();

    if (/^\d+(?:\.\d+)?\s+\d+(?:\.\d+)?/.test(trimmed)) {
      offset += line.length + 1;
      continue;
    }

    if (
      /^(?:BEGIN IONS|END IONS|PEPMASS=|CHARGE=|RTINSECONDS=|SCANS=|SEQ=|TOL=|TOLU=|ITOL=|ITOLU=|CLE=|MASS=|MODS=|IT_MODS=)/i.test(
        trimmed,
      )
    ) {
      offset += line.length + 1;
      continue;
    }

    const kv = trimmed.match(/^([A-Za-z][A-Za-z0-9_ ]*)=(.*)$/);
    const commentKv = trimmed.match(/^(?:#|;)\s*([A-Za-z][A-Za-z0-9_ ]*)\s*[:=]\s*(.+)$/);
    const key = (kv?.[1] ?? commentKv?.[1] ?? "").trim();
    const rawVal = (kv?.[2] ?? commentKv?.[2] ?? "").trim();

    if (key && rawVal && !isAlreadyMasked(rawVal)) {
      metadataLines.add(i);
      const lowerKey = key.toLowerCase();
      let nextVal: string | null = null;

      if (/age/.test(lowerKey)) {
        const ageNum = Number.parseFloat(rawVal);
        if (Number.isFinite(ageNum) && ageNum > 89 && ctx.capAgeOver89) {
          nextVal = "90+";
          addMgfFinding(ctx, offset, {
            ruleId: "mgf-age-over-89",
            ruleName: "MGF Subject Age > 89 (HIPAA Safe Harbor)",
            category: "DOB",
            severity: "critical",
            value: rawVal,
            replacement: nextVal,
            fieldPath: key,
          });
        }
      } else if (/dob|birth/.test(lowerKey)) {
        nextVal = maskStructuredDate(ctx, rawVal, true);
        addMgfFinding(ctx, offset, {
          ruleId: "mgf-birth-date",
          ruleName: "MGF Patient Birth Date",
          category: "DOB",
          severity: "critical",
          value: rawVal,
          replacement: nextVal,
          fieldPath: key,
        });
      } else if (/date|acquired|collected/.test(lowerKey)) {
        nextVal = maskStructuredDate(ctx, rawVal, false);
        addMgfFinding(ctx, offset, {
          ruleId: "mgf-sample-date",
          ruleName: "MGF Acquisition Date",
          category: "DATE",
          severity: "medium",
          value: rawVal,
          replacement: nextVal,
          fieldPath: key,
        });
      } else if (/mrn|patient_?id|subject_?id|accession/.test(lowerKey)) {
        recordSensitiveToken(ctx, rawVal, false);
        nextVal = ctx.vault.getToken("MRN", rawVal, ctx.mode);
        addMgfFinding(ctx, offset, {
          ruleId: "mgf-patient-id",
          ruleName: "MGF Patient Identifier / MRN",
          category: "MRN",
          severity: "critical",
          value: rawVal,
          replacement: nextVal,
          fieldPath: key,
        });
      } else if (/^(?:patient|patient_name|subject|subject_name)$/.test(lowerKey)) {
        recordSensitiveToken(ctx, rawVal, true);
        nextVal = ctx.vault.getToken("PATIENT_NAME", rawVal, ctx.mode);
        addMgfFinding(ctx, offset, {
          ruleId: "mgf-patient-name",
          ruleName: "MGF Patient Name",
          category: "PATIENT_NAME",
          severity: "critical",
          value: rawVal,
          replacement: nextVal,
          fieldPath: key,
        });
      } else if (/useremail|email/.test(lowerKey)) {
        recordSensitiveToken(ctx, rawVal, false);
        nextVal = ctx.vault.getToken("EMAIL", rawVal, ctx.mode);
        addMgfFinding(ctx, offset, {
          ruleId: "mgf-operator-email",
          ruleName: "MGF Operator Email",
          category: "EMAIL",
          severity: "high",
          value: rawVal,
          replacement: nextVal,
          fieldPath: key,
        });
      } else if (/username|operator|physician|clinician/.test(lowerKey)) {
        recordSensitiveToken(ctx, rawVal, true);
        nextVal = ctx.vault.getToken("PRACTITIONER_NAME", rawVal, ctx.mode);
        addMgfFinding(ctx, offset, {
          ruleId: "mgf-practitioner",
          ruleName: "MGF Operator / Clinician Name",
          category: "PRACTITIONER_NAME",
          severity: "high",
          value: rawVal,
          replacement: nextVal,
          fieldPath: key,
        });
      } else if (/institution|hospital|facility|site/.test(lowerKey)) {
        recordSensitiveToken(ctx, rawVal, true);
        nextVal = ctx.vault.getToken("FACILITY_NAME", rawVal, ctx.mode);
        addMgfFinding(ctx, offset, {
          ruleId: "mgf-facility",
          ruleName: "MGF Clinical Facility Name",
          category: "FACILITY_NAME",
          severity: "high",
          value: rawVal,
          replacement: nextVal,
          fieldPath: key,
        });
      } else if (/^(?:title|com|file|rawfile|clinical_note)$/.test(lowerKey)) {
        const pathRes = scrubLocalPathsInText(rawVal);
        let working = pathRes.next;
        if (pathRes.replaced) {
          addMgfFinding(ctx, offset, {
            ruleId: "mgf-local-file-path",
            ruleName: "MGF Workstation File Path",
            category: "ADDRESS",
            severity: "medium",
            value: rawVal,
            replacement: working,
            fieldPath: key,
          });
        }
        const textRes = scanAndDeidentifyText(working, ctx, key);
        if (textRes.findings.length > 0 && textRes.output !== working) {
          working = textRes.output;
          for (const f of textRes.findings) {
            addMgfFinding(ctx, offset, {
              ruleId: `mgf-${f.ruleId}`,
              ruleName: `MGF ${key} (${f.ruleName})`,
              category: f.category,
              severity: f.severity,
              value: rawVal,
              replacement: working,
              fieldPath: key,
            });
          }
        }
        if (working !== rawVal) {
          nextVal = working;
        }
      }

      if (nextVal !== null) {
        if (kv) {
          lines[i] = `${kv[1]}=${nextVal}`;
        } else if (commentKv) {
          const prefixMatch = line.match(/^(\s*(?:#|;)\s*[^:=]+[:=]\s*)/);
          if (prefixMatch?.[1]) {
            lines[i] = `${prefixMatch[1]}${nextVal}`;
          }
        }
      }
    } else if (key && rawVal) {
      // Value is already masked; skip generic comment re-scanning to guarantee idempotency.
    } else if (/^(?:#|;)/.test(trimmed)) {
      metadataLines.add(i);
      const pathRes = scrubLocalPathsInText(line);
      let working = pathRes.next;
      if (pathRes.replaced) {
        addMgfFinding(ctx, offset, {
          ruleId: "mgf-local-file-path",
          ruleName: "MGF Workstation File Path",
          category: "ADDRESS",
          severity: "medium",
          value: line,
          replacement: working,
          fieldPath: "comment",
        });
      }
      const textRes = scanAndDeidentifyText(working, ctx, "comment");
      if (textRes.findings.length > 0 && textRes.output !== working) {
        working = textRes.output;
        for (const f of textRes.findings) {
          addMgfFinding(ctx, offset, {
            ruleId: `mgf-${f.ruleId}`,
            ruleName: `MGF comment (${f.ruleName})`,
            category: f.category,
            severity: f.severity,
            value: line,
            replacement: working,
            fieldPath: "comment",
          });
        }
      }
      lines[i] = working;
    }

    offset += line.length + 1;
  }

  // Second pass: cross-field PII token redaction on metadata & TITLE=/COM=/# comment lines
  if (ctx.sensitiveTokens.size > 0) {
    const ordered = Array.from(ctx.sensitiveTokens).sort((a, b) => b.length - a.length);
    for (let i = 0; i < lines.length; i++) {
      if (!metadataLines.has(i)) continue;
      let line = lines[i] ?? "";
      for (const tok of ordered) {
        const escaped = escapeRegExp(tok);
        const re = new RegExp(`(?<![A-Za-z0-9-])${escaped}(?![A-Za-z0-9-])`, "gi");
        line = line.replace(re, (match) => {
          if (isAlreadyMasked(match)) return match;
          const replacement = ctx.vault.getToken("PATIENT_NAME", match, ctx.mode);
          addMgfFinding(ctx, 0, {
            ruleId: "mgf-cross-field-leak",
            ruleName: "MGF Cross-Field PII Token Leak",
            category: "PATIENT_NAME",
            severity: "high",
            value: match,
            replacement,
            fieldPath: "TITLE/COM",
          });
          return replacement;
        });
      }
      lines[i] = line;
    }
  }

  return { output: lines.join("\n"), findings: ctx.findings };
}

export const SAMPLE_MGF = [
  "# Patient: Elena Vance",
  "# MRN: MRN-884120",
  "# DOB: 1934-02-18",
  "# Age: 92",
  "COM=CSF clinical proteomics triage for Elena Vance at Nordic Proteomics Core",
  "USERNAME=Dr. Marcus Bell",
  "USEREMAIL=m.bell@nordicproteomics.org",
  "BEGIN IONS",
  "TITLE=C:\\Users\\mbell\\LCMS\\Elena_Vance_MRN-884120.raw scan=1420",
  "RTINSECONDS=1842.5",
  "PEPMASS=1219.5521 48200.0",
  "CHARGE=3+",
  "412.2104 1280.5",
  "548.2941 9410.2",
  "715.3612 6320.8",
  "END IONS",
  "",
].join("\n");
