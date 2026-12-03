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

export interface BeaconProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface BeaconContext {
  sourceText: string;
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  secret: string;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
  vault: TokenVault;
  findings: PhiFinding[];
  idMap: Map<string, string>;
  counts: {
    individual: number;
    biosample: number;
    run: number;
    analysis: number;
    cohort: number;
  };
}

const REG_REF = "HIPAA §164.514(b) / GA4GH Beacon v2 Privacy & Security Framework";

const LINKABLE_ID_KEYS = new Map<
  string,
  {
    prefix: "IND" | "BIO" | "RUN" | "ANA" | "COH";
    bucket: keyof BeaconContext["counts"];
    category: PhiCategory;
    ruleId: string;
    ruleName: string;
  }
>([
  [
    "individualId",
    {
      prefix: "IND",
      bucket: "individual",
      category: "PATIENT_NAME",
      ruleId: "beacon-individual-id",
      ruleName: "Beacon v2 Individual Identifier",
    },
  ],
  [
    "biosampleId",
    {
      prefix: "BIO",
      bucket: "biosample",
      category: "MRN",
      ruleId: "beacon-biosample-id",
      ruleName: "Beacon v2 Biosample Identifier",
    },
  ],
  [
    "runId",
    {
      prefix: "RUN",
      bucket: "run",
      category: "ACCOUNT",
      ruleId: "beacon-run-id",
      ruleName: "Beacon v2 Sequencing Run Identifier",
    },
  ],
  [
    "analysisId",
    {
      prefix: "ANA",
      bucket: "analysis",
      category: "ACCOUNT",
      ruleId: "beacon-analysis-id",
      ruleName: "Beacon v2 Analysis Identifier",
    },
  ],
  [
    "cohortId",
    {
      prefix: "COH",
      bucket: "cohort",
      category: "ACCOUNT",
      ruleId: "beacon-cohort-id",
      ruleName: "Beacon v2 Cohort Identifier",
    },
  ],
]);

const ENTITY_COLLECTION_KEYS = new Map<
  string,
  {
    prefix: "IND" | "BIO" | "RUN" | "ANA" | "COH";
    bucket: keyof BeaconContext["counts"];
    ruleId: string;
    ruleName: string;
  }
>([
  [
    "individuals",
    {
      prefix: "IND",
      bucket: "individual",
      ruleId: "beacon-individual-id",
      ruleName: "Beacon v2 Individual Record ID",
    },
  ],
  [
    "biosamples",
    {
      prefix: "BIO",
      bucket: "biosample",
      ruleId: "beacon-biosample-id",
      ruleName: "Beacon v2 Biosample Record ID",
    },
  ],
  [
    "runs",
    {
      prefix: "RUN",
      bucket: "run",
      ruleId: "beacon-run-id",
      ruleName: "Beacon v2 Run Record ID",
    },
  ],
  [
    "analyses",
    {
      prefix: "ANA",
      bucket: "analysis",
      ruleId: "beacon-analysis-id",
      ruleName: "Beacon v2 Analysis Record ID",
    },
  ],
  [
    "cohorts",
    {
      prefix: "COH",
      bucket: "cohort",
      ruleId: "beacon-cohort-id",
      ruleName: "Beacon v2 Cohort Record ID",
    },
  ],
]);

const DIRECT_PII_KEYS = new Set([
  "name",
  "patientname",
  "fullname",
  "familyname",
  "givenname",
  "mrn",
  "patientid",
  "ssn",
  "email",
  "phone",
  "telephone",
  "address",
  "street",
  "city",
  "zipcode",
  "postalcode",
  "physician",
  "clinician",
  "submitter",
  "submittername",
  "hospital",
  "institution",
  "clinic",
  "site",
  "operator",
]);

const DATE_KEYS = new Set([
  "dateofbirth",
  "birthdate",
  "dob",
  "collectiondate",
  "rundate",
  "dateofonset",
  "samplingdate",
]);

const NARRATIVE_KEYS = new Set([
  "notes",
  "note",
  "description",
  "comment",
  "comments",
  "clinicalsummary",
  "reason",
]);

const SAFE_PRESERVE_KEYS = new Set([
  "$schema",
  "apiVersion",
  "beaconId",
  "returnedGranularity",
  "returnedSchemas",
  "variantInternalId",
  "referenceBases",
  "alternateBases",
  "variantType",
  "chromosome",
  "assemblyId",
  "libraryStrategy",
  "librarySource",
  "librarySelection",
  "platform",
  "platformModel",
  "analysisPipeline",
  "aligner",
  "variantCaller",
]);

function isAlreadyRedactedValue(value: string): boolean {
  const trimmed = value.trim();
  return (
    !trimmed ||
    /^\[[A-Z0-9_]+\]$/.test(trimmed) ||
    /^BEACON_(?:IND|BIO|RUN|ANA|COH)_\d+$/.test(trimmed) ||
    /^[A-Za-z0-9_]+:[A-Za-z0-9._-]+$/.test(trimmed)
  );
}

function recordBeaconFinding(
  ctx: BeaconContext,
  opts: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    rawValue: string;
    replacement: string;
    searchHint?: string;
  },
): void {
  const needle = opts.searchHint ?? opts.rawValue;
  const idx = needle ? ctx.sourceText.indexOf(needle) : -1;
  const pos = getLineAndColumn(ctx.sourceText, idx >= 0 ? idx : 0);
  ctx.findings.push({
    ruleId: opts.ruleId,
    ruleName: opts.ruleName,
    category: opts.category,
    severity: opts.severity,
    maskedValue: maskPhiValue(opts.rawValue),
    replacement: opts.replacement,
    line: pos.line,
    column: pos.column,
    start: Math.max(0, idx),
    end: Math.max(0, idx) + needle.length,
    regulationRef: REG_REF,
  });
}

function remapLinkableId(
  ctx: BeaconContext,
  rawId: string,
  spec: {
    prefix: "IND" | "BIO" | "RUN" | "ANA" | "COH";
    bucket: keyof BeaconContext["counts"];
    category: PhiCategory;
    ruleId: string;
    ruleName: string;
  },
): string {
  const trimmed = rawId.trim();
  if (!trimmed || isAlreadyRedactedValue(trimmed) || trimmed === "[REDACTED]") {
    return rawId;
  }
  const existing = ctx.idMap.get(`${spec.prefix}:${trimmed}`);
  if (existing) {
    return existing;
  }
  ctx.counts[spec.bucket] += 1;
  const tokenMode: DeidentifyMode = ctx.mode === "redact" ? "redact" : "pseudonymize";
  const replacement = ctx.vault.getToken(spec.category, trimmed, tokenMode);
  ctx.idMap.set(`${spec.prefix}:${trimmed}`, replacement);
  recordBeaconFinding(ctx, {
    ruleId: spec.ruleId,
    ruleName: spec.ruleName,
    category: spec.category,
    severity: spec.prefix === "IND" || spec.prefix === "BIO" ? "high" : "medium",
    rawValue: trimmed,
    replacement,
  });
  return replacement;
}

function handleIsoDateField(ctx: BeaconContext, key: string, value: string): string {
  const trimmed = value.trim();
  if (!trimmed || /^\[REDACTED/.test(trimmed)) {
    return value;
  }
  const dateOnly = trimmed.slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateOnly)) {
    return value;
  }

  let replacement = "[REDACTED_DATE]";
  if (ctx.mode === "date-shift") {
    replacement = shiftIsoDate(
      trimmed,
      {
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.referenceYear,
        capAgeOver89: ctx.capAgeOver89,
      },
      key.toLowerCase().includes("birth"),
    );
  } else if (ctx.mode === "pseudonymize") {
    replacement = ctx.vault.getToken("DATE", trimmed, ctx.mode);
  }

  recordBeaconFinding(ctx, {
    ruleId: `beacon-${key.toLowerCase()}`,
    ruleName: `Beacon v2 Date Field (${key})`,
    category: "DATE",
    severity: "high",
    rawValue: trimmed,
    replacement,
  });
  return replacement;
}

function scrubAgeDuration(ctx: BeaconContext, value: string): string {
  const trimmed = value.trim();
  const m = /^P(\d+)Y/i.exec(trimmed);
  if (!m || !ctx.capAgeOver89) {
    return value;
  }
  const years = Number.parseInt(m[1] ?? "0", 10);
  if (years <= 89) {
    return value;
  }
  const replacement = "P90Y";
  recordBeaconFinding(ctx, {
    ruleId: "beacon-age-over-89",
    ruleName: "Beacon v2 Age > 89 (HIPAA Safe Harbor Cap)",
    category: "DOB",
    severity: "critical",
    rawValue: trimmed,
    replacement,
  });
  return replacement;
}

function inferEntityContextSpec(entityType: string | undefined): {
  prefix: "IND" | "BIO" | "RUN" | "ANA" | "COH";
  bucket: keyof BeaconContext["counts"];
  category: PhiCategory;
  ruleId: string;
  ruleName: string;
} | null {
  if (!entityType) return null;
  const normalized = entityType.trim().toLowerCase();
  if (normalized === "individual" || normalized === "individuals") {
    return LINKABLE_ID_KEYS.get("individualId") ?? null;
  }
  if (normalized === "biosample" || normalized === "biosamples") {
    return LINKABLE_ID_KEYS.get("biosampleId") ?? null;
  }
  if (normalized === "run" || normalized === "runs") {
    return LINKABLE_ID_KEYS.get("runId") ?? null;
  }
  if (normalized === "analysis" || normalized === "analyses") {
    return LINKABLE_ID_KEYS.get("analysisId") ?? null;
  }
  if (normalized === "cohort" || normalized === "cohorts") {
    return LINKABLE_ID_KEYS.get("cohortId") ?? null;
  }
  return null;
}

function transformBeaconNode(
  ctx: BeaconContext,
  node: unknown,
  parentKey?: string,
  inheritedEntityType?: string,
): unknown {
  if (typeof node === "string") {
    return node;
  }
  if (Array.isArray(node)) {
    return node.map((item) => transformBeaconNode(ctx, item, parentKey, inheritedEntityType));
  }
  if (!node || typeof node !== "object") {
    return node;
  }

  const record = node as Record<string, unknown>;
  const out: Record<string, unknown> = {};

  const setTypeHint =
    typeof record.setType === "string"
      ? record.setType
      : typeof record.entityType === "string"
        ? record.entityType
        : inheritedEntityType;

  for (const [key, val] of Object.entries(record)) {
    const lowerKey = key.toLowerCase();

    if (SAFE_PRESERVE_KEYS.has(key)) {
      out[key] = val;
      continue;
    }

    const colSpec = ENTITY_COLLECTION_KEYS.get(key);
    if (colSpec && Array.isArray(val)) {
      out[key] = val.map((item) => {
        if (item && typeof item === "object" && !Array.isArray(item)) {
          const itemObj = { ...(item as Record<string, unknown>) };
          if (typeof itemObj.id === "string") {
            itemObj.id = remapLinkableId(ctx, itemObj.id, {
              ...colSpec,
              category: colSpec.prefix === "IND" ? "PATIENT_NAME" : "MRN",
            });
          }
          return transformBeaconNode(ctx, itemObj, key, key);
        }
        return transformBeaconNode(ctx, item, key, key);
      });
      continue;
    }

    if (key === "id" && typeof val === "string") {
      // Preserve standard biomedical ontology CURIEs (HP:, NCIT:, MONDO:, UBERON:, OBI:, EFO:, SNOMEDCT:)
      if (/^[A-Za-z0-9_]+:[A-Za-z0-9._-]+$/.test(val.trim())) {
        out[key] = val;
        continue;
      }
      if (Array.isArray(record.results)) {
        out[key] = val;
        continue;
      }
      const idSpec = inferEntityContextSpec(setTypeHint) ?? inferEntityContextSpec(parentKey);
      if (idSpec) {
        out[key] = remapLinkableId(ctx, val, idSpec);
        continue;
      }
    }

    const linkSpec = LINKABLE_ID_KEYS.get(key);
    if (linkSpec && typeof val === "string") {
      out[key] = remapLinkableId(ctx, val, linkSpec);
      continue;
    }

    if (key === "iso8601duration" && typeof val === "string") {
      out[key] = scrubAgeDuration(ctx, val);
      continue;
    }

    if (key === "geographicOrigin" && val && typeof val === "object" && !Array.isArray(val)) {
      const geo = { ...(val as Record<string, unknown>) };
      if (typeof geo.label === "string" && !isAlreadyRedactedValue(geo.label)) {
        const replacement = "[REDACTED_LOCATION]";
        recordBeaconFinding(ctx, {
          ruleId: "beacon-geographic-origin",
          ruleName: "Beacon v2 Geographic Origin Label",
          category: "ADDRESS",
          severity: "high",
          rawValue: geo.label,
          replacement,
        });
        geo.label = replacement;
      }
      out[key] = geo;
      continue;
    }

    if (typeof val === "string") {
      if (DATE_KEYS.has(lowerKey)) {
        out[key] = handleIsoDateField(ctx, key, val);
        continue;
      }

      if (DIRECT_PII_KEYS.has(lowerKey) && !isAlreadyRedactedValue(val)) {
        const category: PhiCategory = lowerKey.includes("email")
          ? "EMAIL"
          : lowerKey.includes("phone") || lowerKey.includes("tel")
            ? "PHONE"
            : lowerKey.includes("mrn") || lowerKey === "patientid"
              ? "MRN"
              : lowerKey.includes("ssn")
                ? "SSN"
                : lowerKey.includes("physician") || lowerKey.includes("clinician")
                  ? "PRACTITIONER_NAME"
                  : lowerKey.includes("hospital") || lowerKey.includes("institution")
                    ? "FACILITY_NAME"
                    : lowerKey.includes("zip") ||
                        lowerKey.includes("postal") ||
                        lowerKey.includes("city") ||
                        lowerKey.includes("address")
                      ? "ADDRESS"
                      : "PATIENT_NAME";
        const replacement =
          ctx.mode === "redact"
            ? `[REDACTED_${category}]`
            : ctx.vault.getToken(category, val, ctx.mode);
        if (val.trim().length >= 3) {
          ctx.idMap.set(`RAW:${val.trim()}`, replacement);
        }
        recordBeaconFinding(ctx, {
          ruleId: `beacon-field-${lowerKey}`,
          ruleName: `Beacon v2 PII Field (${key})`,
          category,
          severity: category === "SSN" || category === "MRN" ? "critical" : "high",
          rawValue: val,
          replacement,
        });
        out[key] = replacement;
        continue;
      }

      if (NARRATIVE_KEYS.has(lowerKey)) {
        const scrubbed = scanAndDeidentifyText(val, {
          profile: ctx.profile,
          mode: ctx.mode,
          shiftDays: ctx.shiftDays,
          referenceYear: ctx.referenceYear,
          capAgeOver89: ctx.capAgeOver89,
          vault: ctx.vault,
        });
        for (const f of scrubbed.findings) {
          recordBeaconFinding(ctx, {
            ruleId: `beacon-narrative-${f.ruleId}`,
            ruleName: `${f.ruleName} (Beacon ${key})`,
            category: f.category,
            severity: f.severity,
            rawValue: val,
            replacement: scrubbed.output,
          });
        }
        out[key] = scrubbed.output;
        continue;
      }

      const inlineScan = scanAndDeidentifyText(val, {
        profile: ctx.profile,
        mode: ctx.mode,
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.referenceYear,
        capAgeOver89: ctx.capAgeOver89,
        vault: ctx.vault,
      });
      if (inlineScan.findings.length > 0) {
        for (const f of inlineScan.findings) {
          recordBeaconFinding(ctx, {
            ruleId: `beacon-inline-${f.ruleId}`,
            ruleName: `${f.ruleName} (Beacon ${key})`,
            category: f.category,
            severity: f.severity,
            rawValue: val,
            replacement: inlineScan.output,
          });
        }
        out[key] = inlineScan.output;
        continue;
      }

      out[key] = val;
      continue;
    }

    out[key] = transformBeaconNode(ctx, val, key, setTypeHint);
  }

  return out;
}

export function isBeaconV2Json(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed.startsWith("{")) {
    return false;
  }
  if (
    !/"(?:beaconId|resultSets|responseSummary|phenotypicFeatures|biosampleId|individualId)"/.test(
      trimmed,
    )
  ) {
    return false;
  }
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return false;
    }
    const meta = parsed.meta as Record<string, unknown> | undefined;
    const response = parsed.response as Record<string, unknown> | undefined;
    const hasMetaBeacon =
      Boolean(meta && typeof meta.beaconId === "string") ||
      (typeof parsed.$schema === "string" && parsed.$schema.toLowerCase().includes("beacon"));
    const hasResponseSets = Boolean(response && Array.isArray(response.resultSets));
    const hasDirectCollections =
      Array.isArray(parsed.individuals) ||
      Array.isArray(parsed.biosamples) ||
      Array.isArray(parsed.resultSets);
    return hasMetaBeacon || hasResponseSets || hasDirectCollections;
  } catch {
    return false;
  }
}

export function processBeaconV2Json(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: BeaconProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const parsed = JSON.parse(input) as Record<string, unknown>;
  const subjectKey = options.subjectId ?? "beacon-v2";
  const shiftDays =
    typeof options.shiftDays === "number" ? options.shiftDays : deriveShiftDays(secret, subjectKey);

  const ctx: BeaconContext = {
    sourceText: input,
    profile,
    mode,
    secret,
    shiftDays,
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? true,
    vault,
    findings: [],
    idMap: new Map(),
    counts: {
      individual: 0,
      biosample: 0,
      run: 0,
      analysis: 0,
      cohort: 0,
    },
  };

  const passOne = transformBeaconNode(ctx, parsed);

  const knownPairs = [...ctx.idMap.entries()]
    .map(([k, rep]) => [k.replace(/^(?:IND|BIO|RUN|ANA|COH|RAW):/, ""), rep] as const)
    .filter(([raw]) => raw.length >= 3)
    .sort(([a], [b]) => b.length - a.length);

  function scrubKnownString(text: string): string {
    let cur = text;
    for (const [raw, rep] of knownPairs) {
      if (cur.includes(raw)) {
        cur = cur.split(raw).join(rep);
        recordBeaconFinding(ctx, {
          ruleId: "beacon-cross-field-propagation",
          ruleName: "Beacon v2 Cross-Field PII Propagation",
          category: "MRN",
          severity: "high",
          rawValue: raw,
          replacement: rep,
        });
      }
    }
    return cur;
  }

  function propagateKnownNode(node: unknown, keyName?: string): unknown {
    if (typeof node === "string") {
      if (keyName && (NARRATIVE_KEYS.has(keyName.toLowerCase()) || keyName === "label")) {
        return scrubKnownString(node);
      }
      return node;
    }
    if (Array.isArray(node)) {
      return node.map((item) => propagateKnownNode(item, keyName));
    }
    if (node && typeof node === "object") {
      const next: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        next[k] = propagateKnownNode(v, k);
      }
      return next;
    }
    return node;
  }

  const transformed = propagateKnownNode(passOne);
  return {
    output: `${JSON.stringify(transformed, null, 2)}\n`,
    findings: ctx.findings,
  };
}

export const SAMPLE_BEACON = JSON.stringify(
  {
    $schema:
      "https://raw.githubusercontent.com/ga4gh-beacon/beacon-v2/main/framework/json/responses/beaconResultsetsResponse.json",
    meta: {
      beaconId: "org.example.genomics.beacon",
      apiVersion: "v2.0.0",
      returnedGranularity: "record",
    },
    responseSummary: {
      exists: true,
      numTotalResults: 1,
    },
    response: {
      resultSets: [
        {
          id: "cohort-brca1",
          setType: "individual",
          exists: true,
          resultsCount: 1,
          results: [
            {
              id: "PAT-VANCE-1934",
              sex: { id: "NCIT:C16576", label: "Female" },
              dateOfBirth: "1934-05-12",
              age: { iso8601duration: "P92Y" },
              geographicOrigin: { id: "GAZ:00002459", label: "Boston, MA 02114" },
              diseases: [
                {
                  diseaseCode: { id: "MONDO:0007254", label: "Breast cancer" },
                  ageOfOnset: { age: { iso8601duration: "P64Y" } },
                },
              ],
              phenotypicFeatures: [
                {
                  featureType: { id: "HP:0003002", label: "Breast carcinoma" },
                  notes:
                    "Patient Eleanor Vance (MRN-88412) referred by Dr. Emily Brooks; contact eleanor.vance@example.org or 617-555-0192.",
                },
              ],
              info: {
                mrn: "MRN-88412",
                physician: "Dr. Emily Brooks",
                hospital: "Massachusetts General Oncology",
                biosampleId: "SPEC-TUMOR-88412",
                variation: {
                  variantInternalId: "17:43094464:G:A",
                  referenceBases: "G",
                  alternateBases: "A",
                  variantType: "SNV",
                },
              },
            },
          ],
        },
      ],
      collections: [
        {
          id: "SPEC-TUMOR-88412",
          setType: "biosample",
          individualId: "PAT-VANCE-1934",
          collectionDate: "2026-04-18",
          sampleOriginType: { id: "UBERON:0000310", label: "Breast" },
        },
      ],
    },
  },
  null,
  2,
);
