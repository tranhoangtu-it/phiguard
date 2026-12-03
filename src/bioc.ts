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

export interface BioCProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface BioCContext {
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

const REG_REF = "HIPAA §164.514(b) / NCBI-NLM BioC Clinical NLP De-identification Standard";

const PHI_INFON_KEYS = new Set([
  "patient_name",
  "patient",
  "subject_name",
  "patient_id",
  "subject_id",
  "mrn",
  "author",
  "annotator",
  "clinician",
  "physician",
  "hospital",
  "facility",
  "institution",
  "dob",
  "birth_date",
  "birthdate",
  "visit_date",
  "record_date",
  "document_date",
  "age",
  "phone",
  "email",
  "address",
]);

const PHI_ANN_TYPES = new Set([
  "PATIENT",
  "PERSON",
  "NAME",
  "DOCTOR",
  "PRACTITIONER",
  "HOSPITAL",
  "ORGANIZATION",
  "LOCATION",
  "DATE",
  "DOB",
  "AGE",
  "ID",
  "MRN",
  "SSN",
  "PHONE",
  "EMAIL",
  "IP",
  "URL",
]);

function isAlreadyMasked(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (/^90\+$/.test(trimmed)) return true;
  if (/^(?:1900-01-01|19000101)$/.test(trimmed)) return true;
  return /^\[(?:REDACTED(?:_[A-Z0-9_]+)?|[A-Z_]+_[A-Za-z0-9]+)\]$/.test(trimmed);
}

function addBioCFinding(
  ctx: BioCContext,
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
  const { line, column } = getLineAndColumn(ctx.source, Math.max(0, offset));
  ctx.findings.push({
    ruleId: params.ruleId,
    ruleName: params.ruleName,
    category: params.category,
    severity: params.severity,
    regulationRef: REG_REF,
    line,
    column,
    start: Math.max(0, offset),
    end: Math.max(0, offset) + clean.length,
    maskedValue: maskPhiValue(clean),
    replacement: params.replacement,
    ...(params.fieldPath ? { fieldPath: params.fieldPath } : {}),
  });
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function recordSensitiveToken(ctx: BioCContext, value: string, splitWords = true): void {
  const trimmed = value.trim();
  if (!trimmed || trimmed.length < 3 || isAlreadyMasked(trimmed)) return;
  ctx.sensitiveTokens.add(trimmed);
  if (!splitWords) return;
  for (const part of trimmed.split(/[\s,;()]+/)) {
    const clean = part.trim();
    if (
      clean.length >= 4 &&
      /[A-Za-z]/.test(clean) &&
      !/^(?:dr|mr|ms|mrs|prof|clinic|center|hospital|institute|general)$/i.test(clean)
    ) {
      ctx.sensitiveTokens.add(clean);
    }
  }
}

function propagateSensitiveTokens(
  text: string,
  tokens: Set<string>,
  maskFn: (tok: string) => string,
): { updated: string; replacements: Array<{ original: string; masked: string }> } {
  const replacements: Array<{ original: string; masked: string }> = [];
  if (!text || tokens.size === 0) return { updated: text, replacements };

  const ordered = Array.from(tokens).sort((a, b) => b.length - a.length);
  let updated = text;
  for (const tok of ordered) {
    const escaped = escapeRegExp(tok);
    const re = new RegExp(`(?<![A-Za-z0-9_-])${escaped}(?![A-Za-z0-9_-])`, "gi");
    updated = updated.replace(re, (match) => {
      if (isAlreadyMasked(match)) return match;
      const masked = maskFn(match);
      replacements.push({ original: match, masked });
      return masked;
    });
  }
  return { updated, replacements };
}

function maskStructuredDate(ctx: BioCContext, raw: string, isDob: boolean): string {
  const shiftCfg = {
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  };
  const iso = raw.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (iso) {
    if (ctx.mode === "date-shift") {
      return shiftIsoDate(iso[0], shiftCfg, isDob);
    }
    return isDob ? "1900-01-01" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  const compact = raw.match(/^(\d{4})(\d{2})(\d{2})$/);
  if (compact) {
    if (ctx.mode === "date-shift") {
      return shiftCompactDate(compact[0], shiftCfg, isDob);
    }
    return isDob ? "19000101" : ctx.vault.getToken("DATE", raw, ctx.mode);
  }
  return ctx.vault.getToken(isDob ? "DOB" : "DATE", raw, ctx.mode);
}

function categoryForTag(normType: string): PhiCategory {
  if (/PATIENT|PERSON|NAME/.test(normType)) return "PATIENT_NAME";
  if (/DOCTOR|PRACTITIONER|AUTHOR|ANNOTATOR|CLINICIAN|PHYSICIAN/.test(normType)) {
    return "PRACTITIONER_NAME";
  }
  if (/HOSPITAL|ORGANIZATION|FACILITY|INSTITUTION/.test(normType)) return "FACILITY_NAME";
  if (/DOB|BIRTH|AGE/.test(normType)) return "DOB";
  if (/DATE/.test(normType)) return "DATE";
  if (/PHONE/.test(normType)) return "PHONE";
  if (/EMAIL/.test(normType)) return "EMAIL";
  if (/SSN/.test(normType)) return "SSN";
  if (/ADDRESS|LOCATION/.test(normType)) return "ADDRESS";
  return "MRN";
}

function scrubFreeText(ctx: BioCContext, text: string, fieldPath: string, offset: number): string {
  const scanned = scanAndDeidentifyText(text, {
    profile: ctx.profile,
    mode: ctx.mode,
    vault: ctx.vault,
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  });
  for (const f of scanned.findings) {
    addBioCFinding(ctx, offset + f.start, {
      ruleId: `bioc-${f.ruleId}`,
      ruleName: `BioC ${f.ruleName}`,
      category: f.category,
      severity: f.severity,
      value: text.slice(f.start, f.end),
      replacement: f.replacement ?? "[REDACTED]",
      fieldPath,
    });
  }
  const prop = propagateSensitiveTokens(scanned.output, ctx.sensitiveTokens, (tok) =>
    ctx.vault.getToken("PATIENT_NAME", tok, ctx.mode),
  );
  for (const r of prop.replacements) {
    addBioCFinding(ctx, offset, {
      ruleId: "bioc-cross-field",
      ruleName: "BioC Cross-Field PII Propagation",
      category: "PATIENT_NAME",
      severity: "high",
      value: r.original,
      replacement: r.masked,
      fieldPath,
    });
  }
  return prop.updated;
}

function maskInfonValue(ctx: BioCContext, normKey: string, val: string, offset: number): string {
  if (isAlreadyMasked(val)) return val;
  if (normKey === "age" && /^\d{1,3}$/.test(val.trim())) {
    if (ctx.capAgeOver89 && Number(val.trim()) > 89) {
      addBioCFinding(ctx, offset, {
        ruleId: "bioc-age-over-89",
        ruleName: "HIPAA Safe Harbor Age > 89 Cap",
        category: "DOB",
        severity: "high",
        value: val,
        replacement: "90+",
        fieldPath: `infon[@key=${normKey}]`,
      });
      return "90+";
    }
    return val;
  }
  if (/^(?:dob|birth_?date|birthdate|visit_?date|record_?date|document_?date)$/.test(normKey)) {
    const isDob = /dob|birth/.test(normKey);
    const repl = maskStructuredDate(ctx, val, isDob);
    addBioCFinding(ctx, offset, {
      ruleId: isDob ? "bioc-infon-dob" : "bioc-infon-date",
      ruleName: isDob ? "BioC DOB Metadata" : "BioC Clinical Date Metadata",
      category: isDob ? "DOB" : "DATE",
      severity: "high",
      value: val,
      replacement: repl,
      fieldPath: `infon[@key=${normKey}]`,
    });
    return repl;
  }
  const cat = categoryForTag(normKey.toUpperCase());
  const repl = ctx.vault.getToken(cat, val, ctx.mode);
  addBioCFinding(ctx, offset, {
    ruleId: `bioc-infon-${normKey}`,
    ruleName: `BioC Sensitive Infon (${normKey})`,
    category: cat,
    severity: cat === "MRN" || cat === "PATIENT_NAME" ? "critical" : "high",
    value: val,
    replacement: repl,
    fieldPath: `infon[@key=${normKey}]`,
  });
  return repl;
}

/**
 * Returns true if input is BioC Clinical NLP XML (`<collection>...<document>...<passage>`) or BioC JSON.
 */
export function isBioCText(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith("<")) {
    return (
      /<collection\b/i.test(trimmed) && /<document\b/i.test(trimmed) && /<passage\b/i.test(trimmed)
    );
  }
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as {
        documents?: Array<{ passages?: Array<{ text?: unknown }> }>;
      };
      if (
        parsed &&
        typeof parsed === "object" &&
        Array.isArray(parsed.documents) &&
        parsed.documents.some(
          (doc) =>
            doc &&
            typeof doc === "object" &&
            Array.isArray(doc.passages) &&
            doc.passages.some((p) => p && typeof p.text === "string"),
        )
      ) {
        return true;
      }
    } catch {
      return false;
    }
  }
  return false;
}

function processBioCXml(ctx: BioCContext): string {
  const xml = ctx.source;

  // Pass 1: discover infon PHI and annotated entity strings inside documents
  for (const m of xml.matchAll(/<infon\s+key=["']([^"']+)["']\s*>([\s\S]*?)<\/infon>/gi)) {
    const k = (m[1] ?? "").trim().toLowerCase();
    const v = (m[2] ?? "").trim();
    if (PHI_INFON_KEYS.has(k) && v) {
      recordSensitiveToken(ctx, v, k.includes("name") || k === "patient" || k === "author");
    }
  }
  for (const m of xml.matchAll(
    /<annotation\b[\s\S]*?<infon\s+key=["']type["']\s*>([^<]+)<\/infon>[\s\S]*?<text>([\s\S]*?)<\/text>/gi,
  )) {
    const annType = (m[1] ?? "").trim().toUpperCase();
    const annText = (m[2] ?? "").trim();
    if (PHI_ANN_TYPES.has(annType) && annText) {
      recordSensitiveToken(
        ctx,
        annText,
        annType === "PATIENT" || annType === "PERSON" || annType === "DOCTOR",
      );
    }
  }

  let out = xml;

  // Scrub <infon key="..."> inside document/passage metadata
  out = out.replace(
    /(<infon\s+key=["']([^"']+)["']\s*>)([\s\S]*?)(<\/infon>)/gi,
    (_full, open: string, rawKey: string, val: string, close: string, offset: number) => {
      const normKey = rawKey.trim().toLowerCase();
      if (!PHI_INFON_KEYS.has(normKey)) return `${open}${val}${close}`;
      const repl = maskInfonValue(ctx, normKey, val.trim(), offset + open.length);
      return `${open}${repl}${close}`;
    },
  );

  // Scrub document-level <id> when non-trivial / PHI-like (e.g. SUBJ-..., MRN-..., or matched token)
  out = out.replace(
    /(<document\b[^>]*>\s*<id>)([\s\S]*?)(<\/id>)/gi,
    (_full, open: string, docId: string, close: string, offset: number) => {
      const cleanId = docId.trim();
      if (!cleanId || isAlreadyMasked(cleanId) || /^\d{1,5}$/.test(cleanId)) {
        return `${open}${docId}${close}`;
      }
      const repl = ctx.vault.getToken("MRN", cleanId, ctx.mode);
      addBioCFinding(ctx, offset + open.length, {
        ruleId: "bioc-document-id",
        ruleName: "BioC Document Identifier",
        category: "MRN",
        severity: "critical",
        value: cleanId,
        replacement: repl,
        fieldPath: "document.id",
      });
      return `${open}${repl}${close}`;
    },
  );

  // Scrub <annotation> text when annotation type is PHI while preserving Disease/Chemical/Gene ontologies
  out = out.replace(
    /(<annotation\b[\s\S]*?<infon\s+key=["']type["']\s*>)([^<]+)(<\/infon>[\s\S]*?<text>)([\s\S]*?)(<\/text>)/gi,
    (
      _full,
      preType: string,
      rawType: string,
      mid: string,
      annText: string,
      closeText: string,
      offset: number,
    ) => {
      const annType = rawType.trim().toUpperCase();
      if (!PHI_ANN_TYPES.has(annType) || isAlreadyMasked(annText)) {
        return `${preType}${rawType}${mid}${annText}${closeText}`;
      }
      const cat = categoryForTag(annType);
      const repl =
        annType === "AGE" && /^\d{1,3}$/.test(annText.trim()) && Number(annText.trim()) > 89
          ? "90+"
          : annType === "DATE" || annType === "DOB"
            ? maskStructuredDate(ctx, annText.trim(), annType === "DOB")
            : ctx.vault.getToken(cat, annText.trim(), ctx.mode);
      addBioCFinding(ctx, offset + preType.length + rawType.length + mid.length, {
        ruleId: "bioc-phi-annotation",
        ruleName: `BioC PHI Annotation (${annType})`,
        category: cat,
        severity: "high",
        value: annText.trim(),
        replacement: repl,
        fieldPath: `annotation[@type=${annType}].text`,
      });
      return `${preType}${rawType}${mid}${repl}${closeText}`;
    },
  );

  // Scrub passage <text> blocks directly nested before annotations (top-level passage text)
  out = out.replace(
    /(<passage\b[^>]*>[\s\S]*?<text>)([\s\S]*?)(<\/text>)/gi,
    (_full, open: string, textBody: string, close: string, offset: number) => {
      const cleaned = scrubFreeText(ctx, textBody, "passage.text", offset + open.length);
      return `${open}${cleaned}${close}`;
    },
  );

  return out;
}

function processBioCJson(ctx: BioCContext): string {
  const root = JSON.parse(ctx.source) as {
    documents?: Array<{
      id?: string;
      infons?: Record<string, string>;
      passages?: Array<{
        text?: string;
        infons?: Record<string, string>;
        annotations?: Array<{
          text?: string;
          infons?: Record<string, string>;
        }>;
      }>;
      annotations?: Array<{
        text?: string;
        infons?: Record<string, string>;
      }>;
    }>;
  };

  // Pass 1: gather sensitive infons & PHI annotations across all documents
  for (const doc of root.documents ?? []) {
    if (doc.infons) {
      for (const [k, v] of Object.entries(doc.infons)) {
        const nk = k.trim().toLowerCase();
        if (PHI_INFON_KEYS.has(nk) && typeof v === "string") {
          recordSensitiveToken(ctx, v, nk.includes("name") || nk === "patient" || nk === "author");
        }
      }
    }
    for (const passage of doc.passages ?? []) {
      for (const ann of [...(passage.annotations ?? []), ...(doc.annotations ?? [])]) {
        const annType = (ann.infons?.type ?? "").trim().toUpperCase();
        if (PHI_ANN_TYPES.has(annType) && typeof ann.text === "string") {
          recordSensitiveToken(ctx, ann.text, annType === "PATIENT" || annType === "PERSON");
        }
      }
    }
  }

  // Pass 2: mutate cloned object preserving disease/chemical/gene annotations & offsets
  for (const doc of root.documents ?? []) {
    if (
      typeof doc.id === "string" &&
      doc.id.trim() &&
      !isAlreadyMasked(doc.id) &&
      !/^\d{1,5}$/.test(doc.id.trim())
    ) {
      const origId = doc.id.trim();
      const repl = ctx.vault.getToken("MRN", origId, ctx.mode);
      addBioCFinding(ctx, ctx.source.indexOf(origId), {
        ruleId: "bioc-document-id",
        ruleName: "BioC Document Identifier",
        category: "MRN",
        severity: "critical",
        value: origId,
        replacement: repl,
        fieldPath: "documents[].id",
      });
      doc.id = repl;
    }

    if (doc.infons) {
      for (const [k, v] of Object.entries(doc.infons)) {
        const nk = k.trim().toLowerCase();
        if (PHI_INFON_KEYS.has(nk) && typeof v === "string") {
          doc.infons[k] = maskInfonValue(ctx, nk, v, Math.max(0, ctx.source.indexOf(v)));
        }
      }
    }

    const maskAnnList = (
      anns: Array<{ text?: string; infons?: Record<string, string> }> | undefined,
    ) => {
      for (const ann of anns ?? []) {
        const annType = (ann.infons?.type ?? "").trim().toUpperCase();
        if (
          PHI_ANN_TYPES.has(annType) &&
          typeof ann.text === "string" &&
          !isAlreadyMasked(ann.text)
        ) {
          const cat = categoryForTag(annType);
          const origText = ann.text.trim();
          const repl =
            annType === "AGE" && /^\d{1,3}$/.test(origText) && Number(origText) > 89
              ? "90+"
              : annType === "DATE" || annType === "DOB"
                ? maskStructuredDate(ctx, origText, annType === "DOB")
                : ctx.vault.getToken(cat, origText, ctx.mode);
          addBioCFinding(ctx, Math.max(0, ctx.source.indexOf(origText)), {
            ruleId: "bioc-phi-annotation",
            ruleName: `BioC PHI Annotation (${annType})`,
            category: cat,
            severity: "high",
            value: origText,
            replacement: repl,
            fieldPath: `annotations[type=${annType}].text`,
          });
          ann.text = repl;
        }
      }
    };

    maskAnnList(doc.annotations);
    for (const passage of doc.passages ?? []) {
      if (typeof passage.text === "string") {
        const off = Math.max(0, ctx.source.indexOf(passage.text));
        passage.text = scrubFreeText(ctx, passage.text, "passages[].text", off);
      }
      maskAnnList(passage.annotations);
    }
  }

  return JSON.stringify(root, null, 2);
}

/**
 * De-identifies BioC Clinical NLP XML or JSON collections while preserving biomedical NER
 * annotations (Disease, Chemical, Gene, MeSH/UMLS identifiers).
 */
export function processBioCText(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: BioCProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const subjectId = options.subjectId ?? "bioc-collection";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectId);
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 !== false;

  if (mode === "date-shift") {
    vault.recordDateShift(subjectId, shiftDays);
  }

  const ctx: BioCContext = {
    source: input,
    profile,
    mode,
    vault,
    shiftDays,
    referenceYear,
    capAgeOver89,
    findings: [],
    sensitiveTokens: new Set<string>(),
  };

  const output = input.trim().startsWith("{") ? processBioCJson(ctx) : processBioCXml(ctx);
  return {
    output,
    findings: ctx.findings,
  };
}

export const SAMPLE_BIOC_XML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  "<collection>",
  "  <source>n2c2-2014-deid</source>",
  "  <date>20250301</date>",
  "  <key>clinical_notes.key</key>",
  "  <document>",
  "    <id>SUBJ-VANCE-1934</id>",
  '    <infon key="patient_name">Elena Vance</infon>',
  '    <infon key="mrn">MRN-884120</infon>',
  '    <infon key="hospital">Nordic General Hospital</infon>',
  '    <infon key="dob">1934-05-12</infon>',
  '    <infon key="age">92</infon>',
  "    <passage>",
  '      <infon key="type">discharge_summary</infon>',
  "      <offset>0</offset>",
  "      <text>Patient Elena Vance (MRN-884120) evaluated at Nordic General Hospital for Acute Myeloid Leukemia; contact 617-555-0194.</text>",
  '      <annotation id="1">',
  '        <infon key="type">PATIENT</infon>',
  '        <location offset="8" length="11"/>',
  "        <text>Elena Vance</text>",
  "      </annotation>",
  '      <annotation id="2">',
  '        <infon key="type">Disease</infon>',
  '        <infon key="identifier">MESH:D015470</infon>',
  '        <location offset="82" length="22"/>',
  "        <text>Acute Myeloid Leukemia</text>",
  "      </annotation>",
  "    </passage>",
  "  </document>",
  "</collection>",
].join("\n");
