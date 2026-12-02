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

export interface PhenopacketProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface PhenopacketContext {
  sourceText: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  shiftDays: number;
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

function isRedactedTimestampOrAge(value: string): boolean {
  const trimmed = value.trim();
  return (
    isAlreadyRedactedValue(trimmed) ||
    /^\d{4}$/.test(trimmed) ||
    /^1900-01-01(?:T00:00:00Z)?$/.test(trimmed)
  );
}

function locateJsonFieldOffset(
  sourceText: string,
  fieldKey: string,
  rawValue: string,
): { start: number; end: number } {
  const quotedKey = `"${fieldKey}"`;
  const quotedVal = JSON.stringify(rawValue);
  let cursor = 0;
  while (cursor < sourceText.length) {
    const keyIdx = sourceText.indexOf(quotedKey, cursor);
    if (keyIdx === -1) break;
    const valIdx = sourceText.indexOf(quotedVal, keyIdx + quotedKey.length);
    if (valIdx !== -1 && valIdx - keyIdx < 240) {
      return { start: valIdx, end: valIdx + quotedVal.length };
    }
    cursor = keyIdx + quotedKey.length;
  }
  const fallbackIdx = sourceText.indexOf(rawValue);
  if (fallbackIdx !== -1) {
    return { start: fallbackIdx, end: fallbackIdx + rawValue.length };
  }
  return { start: 0, end: 0 };
}

function pushFinding(
  ctx: PhenopacketContext,
  opts: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    regulationRef: string;
    rawValue: string;
    replacement: string;
    fieldPath: string;
  },
): void {
  const keyName =
    opts.fieldPath
      .split(".")
      .pop()
      ?.replace(/\[\d+\]$/, "") ?? "value";
  const { start, end } = locateJsonFieldOffset(ctx.sourceText, keyName, opts.rawValue);
  const { line, column } = getLineAndColumn(ctx.sourceText, start);
  ctx.findings.push({
    ruleId: opts.ruleId,
    ruleName: opts.ruleName,
    category: opts.category,
    severity: opts.severity,
    regulationRef: opts.regulationRef,
    line,
    column,
    start,
    end,
    maskedValue: maskPhiValue(opts.rawValue),
    replacement: opts.replacement,
    fieldPath: opts.fieldPath,
  });
}

function transformTokenField(
  value: unknown,
  fieldPath: string,
  category: PhiCategory,
  ruleId: string,
  ruleName: string,
  ctx: PhenopacketContext,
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
    regulationRef: "HIPAA §164.514(b)(2) · GA4GH Phenopackets v2",
    rawValue: value,
    replacement,
    fieldPath,
  });
  return replacement;
}

function transformTimestamp(
  value: unknown,
  fieldPath: string,
  isBirthDate: boolean,
  ctx: PhenopacketContext,
): unknown {
  if (typeof value !== "string" || isRedactedTimestampOrAge(value)) {
    return value;
  }
  const trimmed = value.trim();
  const match = trimmed.match(/^(\d{4}-\d{2}-\d{2})(.*)$/);
  if (!match) {
    return value;
  }
  const datePart = match[1] ?? "";
  const suffix = match[2] ?? "";

  let replacement: string;
  if (ctx.mode === "pseudonymize") {
    replacement = ctx.vault.getToken(isBirthDate ? "DOB" : "DATE", trimmed, ctx.mode);
  } else if (ctx.mode === "redact") {
    const year = Number(datePart.slice(0, 4));
    if (isBirthDate && ctx.capAgeOver89 && Number.isFinite(year) && ctx.referenceYear - year > 89) {
      replacement = "1900-01-01";
    } else {
      replacement = datePart.slice(0, 4);
    }
  } else {
    const shifted = shiftIsoDate(
      datePart,
      {
        shiftDays: ctx.shiftDays,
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

  pushFinding(ctx, {
    ruleId: isBirthDate ? "phenopacket-subject-dob" : "phenopacket-timestamp",
    ruleName: isBirthDate ? "Phenopacket Subject DOB" : "Phenopacket Clinical Timestamp",
    category: isBirthDate ? "DOB" : "DATE",
    severity: isBirthDate ? "critical" : "high",
    regulationRef: "HIPAA §164.514(b)(2)(ii) · GA4GH Phenopackets v2",
    rawValue: value,
    replacement,
    fieldPath,
  });
  return replacement;
}

function transformAgeElement(ageObj: unknown, fieldPath: string, ctx: PhenopacketContext): unknown {
  if (!isPlainRecord(ageObj)) return ageObj;
  const iso = ageObj.iso8601duration;
  if (typeof iso !== "string") return ageObj;
  const yrMatch = iso.trim().match(/^P(\d+)Y/);
  if (!yrMatch?.[1]) return ageObj;
  const years = Number.parseInt(yrMatch[1], 10);
  if (ctx.capAgeOver89 && Number.isFinite(years) && years > 89 && iso.trim() !== "P90Y") {
    const replacement = "P90Y";
    pushFinding(ctx, {
      ruleId: "phenopacket-age-over-89",
      ruleName: "Phenopacket Age >89 Safe Harbor Cap",
      category: "DOB",
      severity: "high",
      regulationRef: "HIPAA §164.514(b)(2)(ii)",
      rawValue: iso,
      replacement,
      fieldPath: `${fieldPath}.iso8601duration`,
    });
    return { ...ageObj, iso8601duration: replacement };
  }
  return ageObj;
}

function transformTimeElement(el: unknown, fieldPath: string, ctx: PhenopacketContext): unknown {
  if (!isPlainRecord(el)) return el;
  const copy = { ...el };
  if (typeof copy.timestamp === "string") {
    copy.timestamp = transformTimestamp(copy.timestamp, `${fieldPath}.timestamp`, false, ctx);
  }
  if (isPlainRecord(copy.age)) {
    copy.age = transformAgeElement(copy.age, `${fieldPath}.age`, ctx);
  }
  if (isPlainRecord(copy.ageRange)) {
    const rangeCopy = { ...copy.ageRange };
    if (isPlainRecord(rangeCopy.start)) {
      rangeCopy.start = transformAgeElement(rangeCopy.start, `${fieldPath}.ageRange.start`, ctx);
    }
    if (isPlainRecord(rangeCopy.end)) {
      rangeCopy.end = transformAgeElement(rangeCopy.end, `${fieldPath}.ageRange.end`, ctx);
    }
    copy.ageRange = rangeCopy;
  }
  if (isPlainRecord(copy.interval)) {
    const intCopy = { ...copy.interval };
    if (typeof intCopy.start === "string") {
      intCopy.start = transformTimestamp(intCopy.start, `${fieldPath}.interval.start`, false, ctx);
    }
    if (typeof intCopy.end === "string") {
      intCopy.end = transformTimestamp(intCopy.end, `${fieldPath}.interval.end`, false, ctx);
    }
    copy.interval = intCopy;
  }
  return copy;
}

function transformNarrativeString(
  raw: unknown,
  fieldPath: string,
  ctx: PhenopacketContext,
): unknown {
  if (typeof raw !== "string" || isAlreadyRedactedValue(raw)) return raw;
  const res = scanAndDeidentifyText(raw, {
    profile: ctx.profile,
    mode: ctx.mode,
    vault: ctx.vault,
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  });
  for (const f of res.findings) {
    ctx.findings.push({
      ...f,
      fieldPath,
    });
  }
  return res.output;
}

function transformFileUri(raw: unknown, fieldPath: string, ctx: PhenopacketContext): unknown {
  if (typeof raw !== "string" || isAlreadyRedactedValue(raw)) return raw;
  const trimmed = raw.trim();
  const extMatch = trimmed.match(/(\.[A-Za-z0-9]{1,8}(?:\.gz)?)$/);
  const extSuffix = extMatch?.[1] ?? "";
  const token = ctx.vault.getToken("URL", trimmed, ctx.mode);
  const replacement = `${token}${extSuffix}`;
  pushFinding(ctx, {
    ruleId: "phenopacket-file-uri",
    ruleName: "Phenopacket Specimen File URI",
    category: "URL",
    severity: "high",
    regulationRef: "HIPAA §164.514(b)(2)(xiii)",
    rawValue: raw,
    replacement,
    fieldPath,
  });
  return replacement;
}

function scrubSubject(subject: unknown, basePath: string, ctx: PhenopacketContext): unknown {
  if (!isPlainRecord(subject)) return subject;
  const out = { ...subject };
  if (typeof out.id === "string") {
    out.id = transformTokenField(
      out.id,
      `${basePath}.id`,
      "MRN",
      "phenopacket-subject-id",
      "Phenopacket Subject ID",
      ctx,
    );
  }
  if (Array.isArray(out.alternateIds)) {
    out.alternateIds = out.alternateIds.map((alt, i) =>
      transformTokenField(
        alt,
        `${basePath}.alternateIds[${i}]`,
        "MRN",
        "phenopacket-subject-alt-id",
        "Phenopacket Subject Alternate ID",
        ctx,
      ),
    );
  }
  if (typeof out.dateOfBirth === "string") {
    out.dateOfBirth = transformTimestamp(out.dateOfBirth, `${basePath}.dateOfBirth`, true, ctx);
  }
  if (isPlainRecord(out.timeAtLastEncounter)) {
    out.timeAtLastEncounter = transformTimeElement(
      out.timeAtLastEncounter,
      `${basePath}.timeAtLastEncounter`,
      ctx,
    );
  }
  if (isPlainRecord(out.vitalStatus)) {
    const vs = { ...out.vitalStatus };
    if (isPlainRecord(vs.timeOfDeath)) {
      vs.timeOfDeath = transformTimeElement(
        vs.timeOfDeath,
        `${basePath}.vitalStatus.timeOfDeath`,
        ctx,
      );
    }
    out.vitalStatus = vs;
  }
  return out;
}

function scrubMetaData(meta: unknown, basePath: string, ctx: PhenopacketContext): unknown {
  if (!isPlainRecord(meta)) return meta;
  const out = { ...meta };
  if (typeof out.created === "string") {
    out.created = transformTimestamp(out.created, `${basePath}.created`, false, ctx);
  }
  if (typeof out.createdBy === "string") {
    out.createdBy = transformTokenField(
      out.createdBy,
      `${basePath}.createdBy`,
      "PRACTITIONER_NAME",
      "phenopacket-metadata-author",
      "Phenopacket MetaData Author",
      ctx,
    );
  }
  if (typeof out.submittedBy === "string") {
    out.submittedBy = transformTokenField(
      out.submittedBy,
      `${basePath}.submittedBy`,
      "FACILITY_NAME",
      "phenopacket-metadata-submitter",
      "Phenopacket MetaData Submitter",
      ctx,
    );
  }
  if (Array.isArray(out.updates)) {
    out.updates = out.updates.map((u, idx) => {
      if (!isPlainRecord(u)) return u;
      const copy = { ...u };
      if (typeof copy.timestamp === "string") {
        copy.timestamp = transformTimestamp(
          copy.timestamp,
          `${basePath}.updates[${idx}].timestamp`,
          false,
          ctx,
        );
      }
      if (typeof copy.updatedBy === "string") {
        copy.updatedBy = transformTokenField(
          copy.updatedBy,
          `${basePath}.updates[${idx}].updatedBy`,
          "PRACTITIONER_NAME",
          "phenopacket-update-author",
          "Phenopacket Update Author",
          ctx,
        );
      }
      if (typeof copy.comment === "string") {
        copy.comment = transformNarrativeString(
          copy.comment,
          `${basePath}.updates[${idx}].comment`,
          ctx,
        );
      }
      return copy;
    });
  }
  return out;
}

function scrubSinglePhenopacket(
  packet: Record<string, unknown>,
  basePath: string,
  ctx: PhenopacketContext,
): Record<string, unknown> {
  const out = { ...packet };
  if (typeof out.id === "string") {
    out.id = transformTokenField(
      out.id,
      `${basePath}.id`,
      "ACCOUNT",
      "phenopacket-packet-id",
      "Phenopacket Case Packet ID",
      ctx,
    );
  }
  if (out.subject !== undefined) {
    out.subject = scrubSubject(out.subject, `${basePath}.subject`, ctx);
  }
  if (Array.isArray(out.phenotypicFeatures)) {
    out.phenotypicFeatures = out.phenotypicFeatures.map((pf, i) => {
      if (!isPlainRecord(pf)) return pf;
      const copy = { ...pf };
      if (typeof copy.description === "string") {
        copy.description = transformNarrativeString(
          copy.description,
          `${basePath}.phenotypicFeatures[${i}].description`,
          ctx,
        );
      }
      if (isPlainRecord(copy.onset)) {
        copy.onset = transformTimeElement(
          copy.onset,
          `${basePath}.phenotypicFeatures[${i}].onset`,
          ctx,
        );
      }
      if (isPlainRecord(copy.resolution)) {
        copy.resolution = transformTimeElement(
          copy.resolution,
          `${basePath}.phenotypicFeatures[${i}].resolution`,
          ctx,
        );
      }
      return copy;
    });
  }
  if (Array.isArray(out.measurements)) {
    out.measurements = out.measurements.map((ms, i) => {
      if (!isPlainRecord(ms)) return ms;
      const copy = { ...ms };
      if (typeof copy.description === "string") {
        copy.description = transformNarrativeString(
          copy.description,
          `${basePath}.measurements[${i}].description`,
          ctx,
        );
      }
      if (isPlainRecord(copy.timeObserved)) {
        copy.timeObserved = transformTimeElement(
          copy.timeObserved,
          `${basePath}.measurements[${i}].timeObserved`,
          ctx,
        );
      }
      return copy;
    });
  }
  if (Array.isArray(out.biosamples)) {
    out.biosamples = out.biosamples.map((bs, i) => {
      if (!isPlainRecord(bs)) return bs;
      const copy = { ...bs };
      if (typeof copy.id === "string") {
        copy.id = transformTokenField(
          copy.id,
          `${basePath}.biosamples[${i}].id`,
          "ACCOUNT",
          "phenopacket-biosample-id",
          "Phenopacket Biosample ID",
          ctx,
        );
      }
      if (typeof copy.individualId === "string") {
        copy.individualId = transformTokenField(
          copy.individualId,
          `${basePath}.biosamples[${i}].individualId`,
          "MRN",
          "phenopacket-biosample-individual",
          "Phenopacket Biosample Individual ID",
          ctx,
        );
      }
      if (typeof copy.derivedFromId === "string") {
        copy.derivedFromId = transformTokenField(
          copy.derivedFromId,
          `${basePath}.biosamples[${i}].derivedFromId`,
          "ACCOUNT",
          "phenopacket-biosample-derived",
          "Phenopacket Biosample Derived ID",
          ctx,
        );
      }
      if (typeof copy.description === "string") {
        copy.description = transformNarrativeString(
          copy.description,
          `${basePath}.biosamples[${i}].description`,
          ctx,
        );
      }
      if (isPlainRecord(copy.timeOfCollection)) {
        copy.timeOfCollection = transformTimeElement(
          copy.timeOfCollection,
          `${basePath}.biosamples[${i}].timeOfCollection`,
          ctx,
        );
      }
      return copy;
    });
  }
  if (Array.isArray(out.interpretations)) {
    out.interpretations = out.interpretations.map((interp, i) => {
      if (!isPlainRecord(interp)) return interp;
      const copy = { ...interp };
      if (typeof copy.id === "string") {
        copy.id = transformTokenField(
          copy.id,
          `${basePath}.interpretations[${i}].id`,
          "ACCOUNT",
          "phenopacket-interpretation-id",
          "Phenopacket Interpretation ID",
          ctx,
        );
      }
      if (typeof copy.summary === "string") {
        copy.summary = transformNarrativeString(
          copy.summary,
          `${basePath}.interpretations[${i}].summary`,
          ctx,
        );
      }
      return copy;
    });
  }
  if (Array.isArray(out.diseases)) {
    out.diseases = out.diseases.map((dis, i) => {
      if (!isPlainRecord(dis)) return dis;
      const copy = { ...dis };
      if (isPlainRecord(copy.onset)) {
        copy.onset = transformTimeElement(copy.onset, `${basePath}.diseases[${i}].onset`, ctx);
      }
      if (isPlainRecord(copy.resolution)) {
        copy.resolution = transformTimeElement(
          copy.resolution,
          `${basePath}.diseases[${i}].resolution`,
          ctx,
        );
      }
      return copy;
    });
  }
  if (Array.isArray(out.medicalActions)) {
    out.medicalActions = out.medicalActions.map((act, i) => {
      if (!isPlainRecord(act)) return act;
      const copy = { ...act };
      if (isPlainRecord(copy.treatmentTarget)) return copy;
      if (isPlainRecord(copy.action)) {
        const inner = { ...copy.action };
        if (isPlainRecord(inner.performed)) {
          inner.performed = transformTimeElement(
            inner.performed,
            `${basePath}.medicalActions[${i}].action.performed`,
            ctx,
          );
        }
        copy.action = inner;
      }
      if (isPlainRecord(copy.procedure) && isPlainRecord(copy.procedure.performed)) {
        copy.procedure = {
          ...copy.procedure,
          performed: transformTimeElement(
            copy.procedure.performed,
            `${basePath}.medicalActions[${i}].procedure.performed`,
            ctx,
          ),
        };
      }
      return copy;
    });
  }
  if (Array.isArray(out.files)) {
    out.files = out.files.map((f, i) => {
      if (!isPlainRecord(f)) return f;
      const copy = { ...f };
      if (typeof copy.uri === "string") {
        copy.uri = transformFileUri(copy.uri, `${basePath}.files[${i}].uri`, ctx);
      }
      return copy;
    });
  }
  if (out.metaData !== undefined) {
    out.metaData = scrubMetaData(out.metaData, `${basePath}.metaData`, ctx);
  }
  return out;
}

function scrubPhenopacketRoot(
  root: Record<string, unknown>,
  basePath: string,
  ctx: PhenopacketContext,
): Record<string, unknown> {
  // Family wrapper: proband + relatives[] + pedigree + metaData
  const probandVal = root.proband;
  if (isPlainRecord(probandVal)) {
    const out = { ...root };
    if (typeof out.id === "string") {
      out.id = transformTokenField(
        out.id,
        `${basePath}.id`,
        "ACCOUNT",
        "phenopacket-family-id",
        "Phenopacket Family ID",
        ctx,
      );
    }
    out.proband = scrubSinglePhenopacket(probandVal, `${basePath}.proband`, ctx);
    if (Array.isArray(out.relatives)) {
      out.relatives = out.relatives.map((rel, idx) =>
        isPlainRecord(rel)
          ? scrubSinglePhenopacket(rel, `${basePath}.relatives[${idx}]`, ctx)
          : rel,
      );
    }
    if (isPlainRecord(out.pedigree) && Array.isArray(out.pedigree.persons)) {
      const pedCopy = { ...out.pedigree };
      pedCopy.persons = out.pedigree.persons.map((person, idx) => {
        if (!isPlainRecord(person)) return person;
        const pCopy = { ...person };
        for (const k of ["familyId", "individualId", "paternalId", "maternalId"] as const) {
          if (typeof pCopy[k] === "string" && pCopy[k] !== "0") {
            pCopy[k] = transformTokenField(
              pCopy[k],
              `${basePath}.pedigree.persons[${idx}].${k}`,
              "MRN",
              "phenopacket-pedigree-id",
              "Phenopacket Pedigree Person ID",
              ctx,
            );
          }
        }
        return pCopy;
      });
      out.pedigree = pedCopy;
    }
    if (out.metaData !== undefined) {
      out.metaData = scrubMetaData(out.metaData, `${basePath}.metaData`, ctx);
    }
    return out;
  }

  // Cohort wrapper: members[] + metaData
  const membersVal = root.members;
  if (Array.isArray(membersVal)) {
    const out = { ...root };
    if (typeof out.id === "string") {
      out.id = transformTokenField(
        out.id,
        `${basePath}.id`,
        "ACCOUNT",
        "phenopacket-cohort-id",
        "Phenopacket Cohort ID",
        ctx,
      );
    }
    if (typeof out.description === "string") {
      out.description = transformNarrativeString(out.description, `${basePath}.description`, ctx);
    }
    out.members = membersVal.map((m, idx) =>
      isPlainRecord(m) ? scrubSinglePhenopacket(m, `${basePath}.members[${idx}]`, ctx) : m,
    );
    if (out.metaData !== undefined) {
      out.metaData = scrubMetaData(out.metaData, `${basePath}.metaData`, ctx);
    }
    return out;
  }

  return scrubSinglePhenopacket(root, basePath, ctx);
}

function isPhenopacketRecord(value: unknown): value is Record<string, unknown> {
  if (!isPlainRecord(value)) return false;
  if (typeof value.resourceType === "string" || typeof value._type === "string") return false;
  if (isPlainRecord(value.metaData)) {
    if (typeof value.metaData.phenopacketSchemaVersion === "string") {
      return true;
    }
    if (
      Array.isArray(value.metaData.resources) &&
      (isPlainRecord(value.subject) || isPlainRecord(value.proband) || Array.isArray(value.members))
    ) {
      return true;
    }
  }
  return false;
}

function extractSubjectKey(record: Record<string, unknown>, fallback?: string): string {
  if (
    isPlainRecord(record.subject) &&
    typeof record.subject.id === "string" &&
    record.subject.id.trim()
  ) {
    return record.subject.id.trim();
  }
  if (
    isPlainRecord(record.proband) &&
    isPlainRecord(record.proband.subject) &&
    typeof record.proband.subject.id === "string" &&
    record.proband.subject.id.trim()
  ) {
    return record.proband.subject.id.trim();
  }
  if (typeof record.id === "string" && record.id.trim()) {
    return record.id.trim();
  }
  return fallback ?? "phenopacket-subject";
}

/**
 * Detects GA4GH Phenopackets v2 (ISO 4454) Phenopacket, Family, or Cohort JSON payloads.
 */
export function isPhenopacketJson(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed || (!trimmed.startsWith("{") && !trimmed.startsWith("["))) {
    return false;
  }
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.length > 0 && parsed.every((item) => isPhenopacketRecord(item));
    }
    return isPhenopacketRecord(parsed);
  } catch {
    return false;
  }
}

/**
 * De-identifies GA4GH Phenopackets v2 JSON payloads while preserving HPO/MONDO/LOINC/HGNC
 * ontologies, genomic variant coordinates, karyotypic sex, and schema metadata.
 */
export function processPhenopacketJson(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: PhenopacketProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const trimmed = input.trim();
  if (!trimmed) {
    return { output: input, findings: [] };
  }

  const parsed = JSON.parse(trimmed) as unknown;
  const findings: PhiFinding[] = [];
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;

  if (Array.isArray(parsed)) {
    const transformed = parsed.map((item, idx) => {
      if (!isPlainRecord(item)) return item;
      const subjectKey = extractSubjectKey(item, options.subjectId);
      const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectKey);
      if (mode === "date-shift") {
        vault.recordDateShift(subjectKey, shiftDays);
      }
      return scrubPhenopacketRoot(item, `$[${idx}]`, {
        sourceText: input,
        profile,
        mode,
        shiftDays,
        referenceYear,
        capAgeOver89,
        vault,
        findings,
      });
    });
    return { output: JSON.stringify(transformed, null, 2), findings };
  }

  if (isPlainRecord(parsed)) {
    const subjectKey = extractSubjectKey(parsed, options.subjectId);
    const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectKey);
    if (mode === "date-shift") {
      vault.recordDateShift(subjectKey, shiftDays);
    }
    const transformed = scrubPhenopacketRoot(parsed, "$", {
      sourceText: input,
      profile,
      mode,
      shiftDays,
      referenceYear,
      capAgeOver89,
      vault,
      findings,
    });
    return { output: JSON.stringify(transformed, null, 2), findings };
  }

  return { output: input, findings };
}

export const SAMPLE_PHENOPACKET = JSON.stringify(
  {
    id: "case-phenopacket-2026-0091",
    subject: {
      id: "PT-884210",
      alternateIds: ["MRN-992184"],
      dateOfBirth: "1934-05-18T00:00:00Z",
      timeAtLastEncounter: {
        age: { iso8601duration: "P92Y" },
        timestamp: "2026-04-12T10:15:00Z",
      },
      sex: "FEMALE",
      karyotypicSex: "XX",
    },
    phenotypicFeatures: [
      {
        type: { id: "HP:0001250", label: "Seizure" },
        description: "Patient: Eleanor Vance (tel 415-555-0192) on outpatient follow-up.",
        onset: { timestamp: "2026-04-09T08:00:00Z" },
      },
    ],
    biosamples: [
      {
        id: "BS-PT884210-01",
        individualId: "PT-884210",
        sampledTissue: { id: "UBERON:0000178", label: "blood" },
        timeOfCollection: { timestamp: "2026-04-10T09:00:00Z" },
        description: "Collected at UCSF Clinical Genetics Lab (SSN 123-45-6789).",
      },
    ],
    interpretations: [
      {
        id: "interp-case-884210",
        progressStatus: "SOLVED",
        diagnosis: {
          disease: { id: "MONDO:0005015", label: "diabetes mellitus" },
          genomicInterpretations: [
            {
              subjectOrBiosampleId: "SCN1A",
              interpretationStatus: "CAUSATIVE",
              variantInterpretation: {
                acmgPathogenicityClassification: "PATHOGENIC",
                variationDescriptor: {
                  id: "var-scn1a-1",
                  geneContext: { valueId: "HGNC:10585", symbol: "SCN1A" },
                  vcfRecord: {
                    genomeAssembly: "GRCh38",
                    chrom: "chr2",
                    pos: 166041234,
                    ref: "C",
                    alt: "T",
                  },
                },
              },
            },
          ],
        },
      },
    ],
    files: [
      {
        uri: "file:///clinical/ucsf/Eleanor_Vance/MRN-992184/exome.vcf.gz",
        fileAttributes: { genomeAssembly: "GRCh38", fileFormat: "vcf" },
      },
    ],
    metaData: {
      created: "2026-04-12T14:22:00Z",
      createdBy: "Dr. Hannah Lin",
      submittedBy: "UCSF Medical Center",
      phenopacketSchemaVersion: "2.0",
      resources: [
        {
          id: "hp",
          name: "Human Phenotype Ontology",
          url: "http://purl.obolibrary.org/obo/hp.owl",
          version: "2026-01-15",
          namespacePrefix: "HP",
          iriPrefix: "http://purl.obolibrary.org/obo/HP_",
        },
      ],
    },
  },
  null,
  2,
);
