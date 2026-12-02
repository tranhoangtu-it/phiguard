import { generalizeHipaaZip } from "./checksums.js";
import { base64ToUtf8, shortPseudonymHash, utf8ToBase64 } from "./crypto-lite.js";
import { deriveShiftDays, shiftIsoDate } from "./date-shift.js";
import { maskPhiValue, scanAndDeidentifyText, scanPlainText } from "./detectors.js";
import { processHl7v2 } from "./hl7v2.js";
import type {
  DeidentifyMode,
  FhirValidationIssue,
  FhirValidationReport,
  JurisdictionProfile,
  PhiCategory,
  PhiFinding,
} from "./types.js";
import type { TokenVault } from "./vault.js";

const RESOURCE_PREFIX: Record<string, string> = {
  Patient: "pat",
  Practitioner: "prac",
  RelatedPerson: "rel",
  Organization: "org",
  Location: "loc",
  Encounter: "enc",
  Observation: "obs",
  Condition: "cond",
  DiagnosticReport: "diag",
  MedicationRequest: "medrx",
  Procedure: "proc",
  Claim: "clm",
  Coverage: "cov",
  DocumentReference: "doc",
};

const SCRUBBABLE_ATTACHMENT_TYPE_RE = /^(text\/|application\/(?:fhir|hl7-v2|xml|json))/i;

const TEXT_DATE_KEYS = new Set([
  "effectiveDateTime",
  "issued",
  "authoredOn",
  "recordedDate",
  "onsetDateTime",
  "abatementDateTime",
  "performedDateTime",
  "occurrenceDateTime",
  "created",
]);

function scrubTextAttachmentData(
  obj: Record<string, unknown>,
  ctx: FhirDeidentifyContext,
  findings: PhiFinding[],
  path: string,
): boolean {
  if (
    typeof obj.contentType !== "string" ||
    typeof obj.data !== "string" ||
    obj.data.trim().length === 0 ||
    !SCRUBBABLE_ATTACHMENT_TYPE_RE.test(obj.contentType.trim())
  ) {
    return false;
  }
  try {
    const decoded = base64ToUtf8(obj.data.trim());
    let innerOut = decoded;
    let innerFindings: PhiFinding[];
    if (decoded.trimStart().startsWith("MSH|")) {
      const hl7Res = processHl7v2(decoded, ctx.profile, ctx.mode, ctx.secret, ctx.vault, {
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.referenceYear,
        capAgeOver89: ctx.capAgeOver89,
      });
      innerOut = hl7Res.output;
      innerFindings = hl7Res.findings;
    } else {
      const txtRes = scanAndDeidentifyText(
        decoded,
        {
          profile: ctx.profile,
          mode: ctx.mode,
          vault: ctx.vault,
          shiftDays: ctx.shiftDays,
          referenceYear: ctx.referenceYear,
          capAgeOver89: ctx.capAgeOver89,
        },
        `${path}.data`,
      );
      innerOut = txtRes.output;
      innerFindings = txtRes.findings;
    }
    if (innerFindings.length > 0) {
      for (const f of innerFindings) {
        findings.push({ ...f, fieldPath: `${path}.data` });
      }
      if (innerOut !== decoded) {
        obj.data = utf8ToBase64(innerOut);
      }
    }
    return true;
  } catch {
    return false;
  }
}

export interface FhirDeidentifyContext {
  profile: JurisdictionProfile;
  mode: DeidentifyMode;
  secret: string;
  vault: TokenVault;
  shiftDays: number;
  referenceYear: number;
  capAgeOver89: boolean;
}

function recordStructuralFinding(
  findings: PhiFinding[],
  ruleId: string,
  ruleName: string,
  category: PhiCategory,
  severity: PhiFinding["severity"],
  regulationRef: string,
  rawValue: string,
  replacement: string,
  fieldPath: string,
): void {
  findings.push({
    ruleId,
    ruleName,
    category,
    severity,
    regulationRef,
    line: 1,
    column: 1,
    start: 0,
    end: 0,
    maskedValue: maskPhiValue(rawValue),
    replacement,
    fieldPath,
  });
}

function formatSafeHarborDate(
  iso: string,
  ctx: FhirDeidentifyContext,
  isBirthDate: boolean,
): string {
  if (ctx.mode === "date-shift") {
    return shiftIsoDate(
      iso,
      {
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.referenceYear,
        capAgeOver89: ctx.capAgeOver89,
      },
      isBirthDate,
    );
  }
  const yearMatch = iso.trim().match(/^(\d{4})/);
  if (!yearMatch?.[1]) return iso;
  const year = Number(yearMatch[1]);
  if (isBirthDate && ctx.capAgeOver89 && ctx.referenceYear - year > 89) {
    return "1900";
  }
  return yearMatch[1];
}

function isRedactedPlaceholder(value: string): boolean {
  return /^\[[A-Z0-9_]+\]$/.test(value.trim());
}

function hasDeidentificationSecurityTag(resource: Record<string, unknown>): boolean {
  const meta = resource.meta;
  if (!meta || typeof meta !== "object") return false;
  const security = (meta as { security?: unknown }).security;
  if (!Array.isArray(security)) return false;
  return security.some(
    (s) =>
      s &&
      typeof s === "object" &&
      ((s as { code?: string }).code === "PSEUDED" || (s as { code?: string }).code === "REDACTED"),
  );
}

function addSecurityTag(resource: Record<string, unknown>, mode: DeidentifyMode): void {
  const meta =
    resource.meta && typeof resource.meta === "object"
      ? { ...(resource.meta as Record<string, unknown>) }
      : {};
  const existingSecurity = Array.isArray(meta.security) ? [...meta.security] : [];
  const code = mode === "redact" ? "REDACTED" : "PSEUDED";
  const alreadyPresent = existingSecurity.some(
    (s) => s && typeof s === "object" && (s as { code?: string }).code === code,
  );
  if (!alreadyPresent) {
    existingSecurity.push({
      system: "http://terminology.hl7.org/CodeSystem/v3-ObservationValue",
      code,
      display: mode === "redact" ? "redacted" : "pseudonymized",
    });
  }
  meta.security = existingSecurity;
  resource.meta = meta;
}

function buildResourceIdMap(
  root: Record<string, unknown>,
  ctx: FhirDeidentifyContext,
): Map<string, string> {
  const idMap = new Map<string, string>();
  const register = (res: Record<string, unknown>, fullUrl?: string) => {
    if (hasDeidentificationSecurityTag(res)) return;
    const rType = typeof res.resourceType === "string" ? res.resourceType : undefined;
    const oldId = typeof res.id === "string" ? res.id : undefined;
    if (!rType || !oldId) return;
    const prefix = RESOURCE_PREFIX[rType] ?? "res";
    const newId =
      ctx.mode === "redact"
        ? `${prefix}-${shortPseudonymHash("phiguard-redact", rType, oldId).slice(0, 6)}`
        : `${prefix}-${shortPseudonymHash(ctx.secret || "phiguard-key", rType, oldId)}`;
    idMap.set(`${rType}/${oldId}`, `${rType}/${newId}`);
    idMap.set(`id:${rType}:${oldId}`, newId);
    if (fullUrl) {
      idMap.set(
        fullUrl,
        `urn:uuid:${shortPseudonymHash(ctx.secret || "phiguard-key", "urn", fullUrl)}`,
      );
    }
  };

  if (root.resourceType === "Bundle" && Array.isArray(root.entry)) {
    for (const entry of root.entry) {
      if (entry && typeof entry === "object") {
        const entryObj = entry as Record<string, unknown>;
        if (entryObj.resource && typeof entryObj.resource === "object") {
          register(
            entryObj.resource as Record<string, unknown>,
            typeof entryObj.fullUrl === "string" ? entryObj.fullUrl : undefined,
          );
        }
      }
    }
  } else {
    register(root);
  }
  return idMap;
}

function scrubNarrativeXhtml(
  divHtml: string,
  ctx: FhirDeidentifyContext,
  findings: PhiFinding[],
  fieldPath: string,
): string {
  const res = scanAndDeidentifyText(
    divHtml,
    {
      profile: ctx.profile,
      mode: ctx.mode,
      vault: ctx.vault,
      shiftDays: ctx.shiftDays,
      referenceYear: ctx.referenceYear,
      capAgeOver89: ctx.capAgeOver89,
    },
    fieldPath,
  );
  findings.push(...res.findings);
  return res.output;
}

function omitKeys(
  obj: Record<string, unknown>,
  excluded: readonly string[],
): Record<string, unknown> {
  const copy: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(obj)) {
    if (!excluded.includes(key)) {
      copy[key] = value;
    }
  }
  return copy;
}

function scrubHumanNameArray(
  names: unknown[],
  category: PhiCategory,
  ctx: FhirDeidentifyContext,
  findings: PhiFinding[],
  basePath: string,
): unknown[] {
  return names.map((item, idx) => {
    if (!item || typeof item !== "object") return item;
    const n = omitKeys(item as Record<string, unknown>, ["prefix", "suffix"]);
    const rawParts: string[] = [];
    if (typeof n.text === "string") rawParts.push(n.text);
    if (Array.isArray(n.given)) rawParts.push(...n.given.map(String));
    if (typeof n.family === "string") rawParts.push(n.family);
    const fullRaw = rawParts.join(" ").trim() || "Unknown";
    if (rawParts.length > 0 && rawParts.every((p) => isRedactedPlaceholder(p))) {
      return n;
    }
    const token = ctx.vault.getToken(category, fullRaw, ctx.mode);

    recordStructuralFinding(
      findings,
      category === "PATIENT_NAME" ? "fhir-patient-name" : "fhir-practitioner-name",
      `FHIR ${category}`,
      category,
      category === "PATIENT_NAME" ? "critical" : "medium",
      "45 CFR §164.514(b)(2)(i)(A)",
      fullRaw,
      token,
      `${basePath}.name[${idx}]`,
    );

    if (typeof n.family === "string") n.family = token;
    if (Array.isArray(n.given)) n.given = [token];
    if (typeof n.text === "string" || (!n.family && !n.given)) n.text = token;
    return n;
  });
}

function scrubAddressArray(
  addresses: unknown[],
  ctx: FhirDeidentifyContext,
  findings: PhiFinding[],
  basePath: string,
): unknown[] {
  return addresses.map((item, idx) => {
    if (!item || typeof item !== "object") return item;
    const a = omitKeys(item as Record<string, unknown>, ["text", "district"]);
    if (Array.isArray(a.line) && a.line.length > 0) {
      const rawLine = a.line.map(String).join(", ");
      if (!a.line.every((part) => isRedactedPlaceholder(String(part)))) {
        const token = ctx.vault.getToken("ADDRESS", rawLine, ctx.mode);
        recordStructuralFinding(
          findings,
          "fhir-address-line",
          "FHIR Street Address",
          "ADDRESS",
          "high",
          "45 CFR §164.514(b)(2)(i)(B)",
          rawLine,
          token,
          `${basePath}.address[${idx}].line`,
        );
        a.line = [token];
      }
    }
    if (typeof a.city === "string" && a.city.trim() && !isRedactedPlaceholder(a.city)) {
      const token = ctx.vault.getToken("ADDRESS", a.city, ctx.mode);
      recordStructuralFinding(
        findings,
        "fhir-address-city",
        "FHIR City Subdivision",
        "ADDRESS",
        "medium",
        "45 CFR §164.514(b)(2)(i)(B)",
        a.city,
        token,
        `${basePath}.address[${idx}].city`,
      );
      a.city = token;
    }
    if (typeof a.postalCode === "string" && a.postalCode.trim()) {
      const originalZip = a.postalCode;
      const generalized = generalizeHipaaZip(originalZip);
      if (generalized !== originalZip) {
        recordStructuralFinding(
          findings,
          "fhir-postal-code",
          "FHIR Postal Code",
          "ZIP_POSTAL",
          "medium",
          "45 CFR §164.514(b)(2)(i)(B)",
          originalZip,
          generalized,
          `${basePath}.address[${idx}].postalCode`,
        );
        a.postalCode = generalized;
      }
    }
    return a;
  });
}

function deidentifyResourceNode(
  node: unknown,
  ctx: FhirDeidentifyContext,
  idMap: Map<string, string>,
  findings: PhiFinding[],
  path: string,
): unknown {
  if (Array.isArray(node)) {
    return node.map((item, idx) =>
      deidentifyResourceNode(item, ctx, idMap, findings, `${path}[${idx}]`),
    );
  }
  if (!node || typeof node !== "object") {
    return node;
  }

  const obj = { ...(node as Record<string, unknown>) };
  const resourceType = typeof obj.resourceType === "string" ? obj.resourceType : undefined;

  if (resourceType && typeof obj.id === "string") {
    const mappedId = idMap.get(`id:${resourceType}:${obj.id}`);
    if (mappedId && mappedId !== obj.id) {
      recordStructuralFinding(
        findings,
        "fhir-resource-id",
        "FHIR Resource Identifier",
        "MRN",
        "high",
        "45 CFR §164.514(b)(2)(i)(H)/(R)",
        obj.id,
        mappedId,
        `${path}.id`,
      );
      obj.id = mappedId;
    }
  }

  // Rewrite fullUrl in Bundle entries
  if (typeof obj.fullUrl === "string") {
    const mappedFullUrl = idMap.get(obj.fullUrl);
    if (mappedFullUrl) {
      obj.fullUrl = mappedFullUrl;
    } else if (obj.resource && typeof obj.resource === "object") {
      const rt = (obj.resource as { resourceType?: string }).resourceType;
      const rid = (obj.resource as { id?: string }).id;
      if (rt && rid) {
        const mappedId = idMap.get(`id:${rt}:${rid}`);
        if (mappedId) {
          obj.fullUrl = `${rt}/${mappedId}`;
        }
      }
    }
  }

  // Rewrite Reference strings consistently across the entire Bundle
  if (typeof obj.reference === "string") {
    const mappedRef = idMap.get(obj.reference);
    if (mappedRef) {
      obj.reference = mappedRef;
    }
    if (
      typeof obj.display === "string" &&
      obj.display.trim() &&
      !isRedactedPlaceholder(obj.display)
    ) {
      const cat: PhiCategory = obj.reference?.toString().startsWith("Practitioner")
        ? "PRACTITIONER_NAME"
        : obj.reference?.toString().startsWith("Organization")
          ? "FACILITY_NAME"
          : "PATIENT_NAME";
      const token = ctx.vault.getToken(cat, obj.display, ctx.mode);
      recordStructuralFinding(
        findings,
        "fhir-reference-display",
        "FHIR Reference Display Name",
        cat,
        cat === "PATIENT_NAME" ? "critical" : "medium",
        "45 CFR §164.514(b)(2)(i)(A)",
        obj.display,
        token,
        `${path}.display`,
      );
      obj.display = token;
    }
  }

  if (
    resourceType === "Patient" ||
    resourceType === "RelatedPerson" ||
    resourceType === "Practitioner"
  ) {
    const nameCat: PhiCategory =
      resourceType === "Practitioner" ? "PRACTITIONER_NAME" : "PATIENT_NAME";
    if (Array.isArray(obj.name)) {
      obj.name = scrubHumanNameArray(obj.name, nameCat, ctx, findings, path);
    }
    if (Array.isArray(obj.telecom)) {
      obj.telecom = obj.telecom.map((t, idx) => {
        if (!t || typeof t !== "object") return t;
        const tObj = { ...(t as Record<string, unknown>) };
        if (
          typeof tObj.value === "string" &&
          tObj.value.trim() &&
          !isRedactedPlaceholder(tObj.value)
        ) {
          const cat: PhiCategory = tObj.system === "email" ? "EMAIL" : "PHONE";
          const token = ctx.vault.getToken(cat, tObj.value, ctx.mode);
          recordStructuralFinding(
            findings,
            "fhir-telecom",
            "FHIR Contact Telecom",
            cat,
            "high",
            "45 CFR §164.514(b)(2)(i)(D)/(F)",
            tObj.value,
            token,
            `${path}.telecom[${idx}].value`,
          );
          tObj.value = token;
        }
        return tObj;
      });
    }
    if (Array.isArray(obj.address)) {
      obj.address = scrubAddressArray(obj.address, ctx, findings, path);
    }
    if (typeof obj.birthDate === "string" && obj.birthDate.trim()) {
      const nextDate = formatSafeHarborDate(obj.birthDate, ctx, true);
      if (nextDate !== obj.birthDate) {
        recordStructuralFinding(
          findings,
          "fhir-birth-date",
          "FHIR Patient Birth Date",
          "DOB",
          "high",
          "45 CFR §164.514(b)(2)(i)(C)",
          obj.birthDate,
          nextDate,
          `${path}.birthDate`,
        );
        obj.birthDate = nextDate;
      }
    }
    if (Array.isArray(obj.photo)) {
      recordStructuralFinding(
        findings,
        "fhir-biometric-photo",
        "FHIR Full-Face Photo",
        "VEHICLE_DEVICE",
        "critical",
        "45 CFR §164.514(b)(2)(i)(P)",
        "[photo-attachment]",
        "[REMOVED]",
        `${path}.photo`,
      );
      obj.photo = undefined;
    }
  }

  if (resourceType === "Organization" && typeof obj.name === "string" && obj.name.trim()) {
    if (!isRedactedPlaceholder(obj.name)) {
      const token = ctx.vault.getToken("FACILITY_NAME", obj.name, ctx.mode);
      recordStructuralFinding(
        findings,
        "fhir-organization-name",
        "FHIR Facility / Organization Name",
        "FACILITY_NAME",
        "medium",
        "45 CFR §164.514(b)(2)(i)(B)",
        obj.name,
        token,
        `${path}.name`,
      );
      obj.name = token;
    }
    if (Array.isArray(obj.address)) {
      obj.address = scrubAddressArray(obj.address, ctx, findings, path);
    }
  }

  if (Array.isArray(obj.identifier)) {
    obj.identifier = obj.identifier.map((idItem, idx) => {
      if (!idItem || typeof idItem !== "object") return idItem;
      const idObj = { ...(idItem as Record<string, unknown>) };
      if (
        typeof idObj.value === "string" &&
        idObj.value.trim() &&
        !isRedactedPlaceholder(idObj.value)
      ) {
        const system = String(idObj.system ?? "").toLowerCase();
        let cat: PhiCategory = "MRN";
        if (system.includes("ssn") || system.includes("us-ssn")) cat = "SSN";
        else if (system.includes("npi")) cat = "NPI";
        else if (system.includes("bhyt")) cat = "BHYT";
        else if (system.includes("cccd")) cat = "CCCD";
        else if (system.includes("mynumber")) cat = "MYNUMBER";

        const token = ctx.vault.getToken(cat, idObj.value, ctx.mode);
        recordStructuralFinding(
          findings,
          "fhir-identifier",
          "FHIR Identifier Value",
          cat,
          "critical",
          "45 CFR §164.514(b)(2)(i)(G)-(I)",
          idObj.value,
          token,
          `${path}.identifier[${idx}].value`,
        );
        idObj.value = token;
      }
      return idObj;
    });
  }

  if (obj.period && typeof obj.period === "object") {
    const period = { ...(obj.period as Record<string, unknown>) };
    for (const key of ["start", "end"] as const) {
      const val = period[key];
      if (typeof val === "string" && val.trim()) {
        const nextVal = formatSafeHarborDate(val, ctx, false);
        if (nextVal !== val) {
          recordStructuralFinding(
            findings,
            "fhir-period-date",
            "FHIR Period Timestamp",
            "DATE",
            "medium",
            "45 CFR §164.514(b)(2)(i)(C)",
            val,
            nextVal,
            `${path}.period.${key}`,
          );
          period[key] = nextVal;
        }
      }
    }
    obj.period = period;
  }

  for (const key of TEXT_DATE_KEYS) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) {
      const nextVal = formatSafeHarborDate(val, ctx, false);
      if (nextVal !== val) {
        recordStructuralFinding(
          findings,
          "fhir-clinical-date",
          `FHIR Clinical Date (${key})`,
          "DATE",
          "medium",
          "45 CFR §164.514(b)(2)(i)(C)",
          val,
          nextVal,
          `${path}.${key}`,
        );
        obj[key] = nextVal;
      }
    }
  }

  // Scrub narrative XHTML div (`text.div`) and free-text notes/conclusions
  if (obj.text && typeof obj.text === "object") {
    const textObj = { ...(obj.text as Record<string, unknown>) };
    if (typeof textObj.div === "string") {
      textObj.div = scrubNarrativeXhtml(textObj.div, ctx, findings, `${path}.text.div`);
    }
    obj.text = textObj;
  }

  if (typeof obj.conclusion === "string" && obj.conclusion.trim()) {
    obj.conclusion = scrubNarrativeXhtml(obj.conclusion, ctx, findings, `${path}.conclusion`);
  }

  const attachmentHandled = scrubTextAttachmentData(obj, ctx, findings, path);

  for (const key of Object.keys(obj)) {
    if (
      key === "resourceType" ||
      key === "id" ||
      key === "name" ||
      key === "telecom" ||
      key === "address" ||
      key === "birthDate" ||
      key === "identifier" ||
      key === "period" ||
      key === "text" ||
      key === "conclusion" ||
      (attachmentHandled && (key === "data" || key === "contentType")) ||
      TEXT_DATE_KEYS.has(key)
    ) {
      continue;
    }
    if (key === "note" && Array.isArray(obj.note)) {
      obj.note = obj.note.map((nItem, idx) => {
        if (!nItem || typeof nItem !== "object") return nItem;
        const nCopy = { ...(nItem as Record<string, unknown>) };
        if (typeof nCopy.text === "string") {
          nCopy.text = scrubNarrativeXhtml(nCopy.text, ctx, findings, `${path}.note[${idx}].text`);
        }
        return nCopy;
      });
      continue;
    }
    const child = obj[key];
    if (child && typeof child === "object") {
      obj[key] = deidentifyResourceNode(child, ctx, idMap, findings, `${path}.${key}`);
    }
  }

  if (resourceType) {
    addSecurityTag(obj, ctx.mode);
  }
  return obj;
}

export function processFhirJson(
  jsonText: string,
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
  const parsed = JSON.parse(jsonText) as Record<string, unknown>;
  const rootType = typeof parsed.resourceType === "string" ? parsed.resourceType : "Resource";
  const subjectKey = options.subjectId ?? String(parsed.id ?? rootType);
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectKey);
  if (mode === "date-shift") {
    vault.recordDateShift(subjectKey, shiftDays);
  }

  const ctx: FhirDeidentifyContext = {
    profile,
    mode,
    secret,
    vault,
    shiftDays,
    referenceYear: options.referenceYear ?? new Date().getUTCFullYear(),
    capAgeOver89: options.capAgeOver89 ?? true,
  };

  const idMap = buildResourceIdMap(parsed, ctx);
  const findings: PhiFinding[] = [];
  const transformed = deidentifyResourceNode(parsed, ctx, idMap, findings, rootType);

  return {
    output: JSON.stringify(transformed, null, 2),
    findings,
  };
}

/**
 * Validates HL7 FHIR R4/R5 JSON structure AND checks for HIPAA Safe Harbor / regional PHI leakage.
 */
export function validateFhirHipaa(
  jsonText: string,
  profile: JurisdictionProfile = "hipaa",
  referenceYear = new Date().getUTCFullYear(),
): FhirValidationReport {
  const issues: FhirValidationIssue[] = [];
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(jsonText) as Record<string, unknown>;
  } catch (err) {
    return {
      validStructure: false,
      hipaaCompliant: false,
      resourceType: "InvalidJSON",
      entryCount: 0,
      score: 0,
      grade: "F",
      issues: [
        {
          severity: "critical",
          code: "invalid-json",
          path: "$",
          message: err instanceof Error ? err.message : "Malformed JSON document",
          regulationRef: "HL7 FHIR R4 Core",
        },
      ],
    };
  }

  const rootType = typeof parsed.resourceType === "string" ? parsed.resourceType : "";
  if (!rootType) {
    issues.push({
      severity: "critical",
      code: "missing-resource-type",
      path: "$.resourceType",
      message: "FHIR resource missing required 'resourceType' field.",
      regulationRef: "HL7 FHIR R4 Core",
    });
  }

  const resources: Array<{ res: Record<string, unknown>; path: string }> = [];
  const definedKeys = new Set<string>();

  if (rootType === "Bundle") {
    if (typeof parsed.type !== "string" || !parsed.type.trim()) {
      issues.push({
        severity: "high",
        code: "bundle-missing-type",
        path: "Bundle.type",
        message:
          "FHIR Bundle is missing required 'type' field (e.g., collection, transaction, searchset).",
        regulationRef: "HL7 FHIR R4 Bundle",
      });
    }
    const entries = Array.isArray(parsed.entry) ? parsed.entry : [];
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i] as Record<string, unknown> | undefined;
      if (e?.resource && typeof e.resource === "object") {
        const res = e.resource as Record<string, unknown>;
        resources.push({ res, path: `Bundle.entry[${i}].resource` });
        if (typeof res.resourceType === "string" && typeof res.id === "string") {
          definedKeys.add(`${res.resourceType}/${res.id}`);
        }
      }
    }
  } else {
    resources.push({ res: parsed, path: rootType || "Resource" });
  }

  const checkPhiInResource = (res: Record<string, unknown>, basePath: string) => {
    const rt = typeof res.resourceType === "string" ? res.resourceType : "Resource";
    if (rt === "Patient" || rt === "Practitioner" || rt === "RelatedPerson") {
      if (Array.isArray(res.name)) {
        for (const n of res.name) {
          const nameObj = n as { text?: unknown; family?: unknown; given?: unknown[] } | undefined;
          const candidates = [
            nameObj?.text,
            nameObj?.family,
            ...(Array.isArray(nameObj?.given) ? nameObj.given : []),
          ].filter((v): v is string => typeof v === "string" && v.trim().length > 0);
          for (const textVal of candidates) {
            if (!/^\[[A-Z0-9_]+\]$/.test(textVal.trim())) {
              issues.push({
                severity: "critical",
                code: "unredacted-human-name",
                path: `${basePath}.name`,
                message: `Unredacted ${rt} name detected (${maskPhiValue(textVal)}).`,
                regulationRef: "45 CFR §164.514(b)(2)(i)(A)",
              });
              break;
            }
          }
        }
      }
      if (Array.isArray(res.telecom)) {
        for (const t of res.telecom) {
          const val = String((t as { value?: string })?.value ?? "");
          if (val && !/^\[[A-Z0-9_]+\]$/.test(val)) {
            issues.push({
              severity: "high",
              code: "unredacted-telecom",
              path: `${basePath}.telecom`,
              message: `Unredacted telecom contact (${maskPhiValue(val)}).`,
              regulationRef: "45 CFR §164.514(b)(2)(i)(D)-(F)",
            });
          }
        }
      }
      if (typeof res.birthDate === "string") {
        if (/^\d{4}-\d{2}-\d{2}/.test(res.birthDate)) {
          issues.push({
            severity: "high",
            code: "full-birth-date",
            path: `${basePath}.birthDate`,
            message:
              "Full birthDate exposes month/day under HIPAA Safe Harbor (expected YYYY or 1900 for >89).",
            regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
          });
        } else if (/^\d{4}$/.test(res.birthDate)) {
          const yr = Number(res.birthDate);
          if (yr !== 1900 && referenceYear - yr > 89) {
            issues.push({
              severity: "high",
              code: "age-over-89-unaggregated",
              path: `${basePath}.birthDate`,
              message: `Birth year ${yr} reveals age > 89 (must aggregate into '1900' under Safe Harbor).`,
              regulationRef: "45 CFR §164.514(b)(2)(i)(C)",
            });
          }
        }
      }
      if (Array.isArray(res.address)) {
        for (const a of res.address) {
          const zip = String((a as { postalCode?: string })?.postalCode ?? "");
          if (/^\d{5}/.test(zip) && !zip.endsWith("00")) {
            issues.push({
              severity: "medium",
              code: "unredacted-full-zip",
              path: `${basePath}.address.postalCode`,
              message: `5-digit ZIP (${maskPhiValue(zip)}) violates Safe Harbor ZIP-3 generalization.`,
              regulationRef: "45 CFR §164.514(b)(2)(i)(B)",
            });
          }
        }
      }
    }

    if (Array.isArray(res.identifier)) {
      for (const item of res.identifier) {
        const val = String((item as { value?: string })?.value ?? "");
        if (val && !/^\[[A-Z0-9_]+\]$/.test(val)) {
          issues.push({
            severity: "critical",
            code: "unredacted-identifier",
            path: `${basePath}.identifier`,
            message: `Unredacted resource identifier (${maskPhiValue(val)}).`,
            regulationRef: "45 CFR §164.514(b)(2)(i)(G)-(I)",
          });
        }
      }
    }

    if (res.text && typeof (res.text as { div?: unknown }).div === "string") {
      const divStr = (res.text as { div: string }).div;
      const narrativeScan = scanPlainText(divStr, profile, "fhir");
      if (narrativeScan.summary.totalFindings > 0) {
        issues.push({
          severity: "high",
          code: "unredacted-narrative-div",
          path: `${basePath}.text.div`,
          message: `FHIR XHTML text.div contains ${narrativeScan.summary.totalFindings} unredacted PHI span(s).`,
          regulationRef: "45 CFR §164.514(b)(2)",
        });
      }
    }

    const checkAttachments = (node: unknown, p: string) => {
      if (Array.isArray(node)) {
        node.forEach((v, idx) => checkAttachments(v, `${p}[${idx}]`));
        return;
      }
      if (!node || typeof node !== "object") return;
      const rec = node as Record<string, unknown>;
      if (
        typeof rec.contentType === "string" &&
        typeof rec.data === "string" &&
        rec.data.trim().length > 0 &&
        SCRUBBABLE_ATTACHMENT_TYPE_RE.test(rec.contentType.trim())
      ) {
        try {
          const decoded = base64ToUtf8(rec.data.trim());
          const innerScan = scanPlainText(decoded, profile, "fhir");
          if (innerScan.summary.totalFindings > 0) {
            issues.push({
              severity: "high",
              code: "unredacted-attachment-data",
              path: `${p}.data`,
              message: `FHIR Attachment.data (${rec.contentType}) contains ${innerScan.summary.totalFindings} unredacted PHI span(s).`,
              regulationRef: "45 CFR §164.514(b)(2)",
            });
          }
        } catch {
          // Ignore malformed base64
        }
      }
      for (const k of Object.keys(rec)) {
        checkAttachments(rec[k], `${p}.${k}`);
      }
    };
    checkAttachments(res, basePath);
  };

  for (const { res, path } of resources) {
    checkPhiInResource(res, path);
  }

  // Verify Bundle local references resolve cleanly
  if (rootType === "Bundle") {
    const checkRefs = (obj: unknown, p: string) => {
      if (Array.isArray(obj)) {
        obj.forEach((v, i) => checkRefs(v, `${p}[${i}]`));
        return;
      }
      if (!obj || typeof obj !== "object") return;
      const rec = obj as Record<string, unknown>;
      if (typeof rec.reference === "string" && /^[A-Za-z]+\/[A-Za-z0-9-]+$/.test(rec.reference)) {
        if (definedKeys.size > 0 && !definedKeys.has(rec.reference)) {
          // Only warn when Bundle holds multiple entries referencing local resource type
          const [refType] = rec.reference.split("/");
          const hasTypeInBundle = resources.some((r) => r.res.resourceType === refType);
          if (hasTypeInBundle) {
            issues.push({
              severity: "medium",
              code: "dangling-bundle-reference",
              path: `${p}.reference`,
              message: `Local Bundle reference '${rec.reference}' does not match any entry resource.`,
              regulationRef: "HL7 FHIR R4 Referential Integrity",
            });
          }
        }
      }
      for (const k of Object.keys(rec)) {
        checkRefs(rec[k], `${p}.${k}`);
      }
    };
    checkRefs(parsed, "Bundle");
  }

  let penalty = 0;
  for (const issue of issues) {
    penalty += issue.severity === "critical" ? 18 : issue.severity === "high" ? 10 : 5;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const grade =
    score === 100
      ? "A+"
      : score >= 90
        ? "A"
        : score >= 75
          ? "B"
          : score >= 60
            ? "C"
            : score >= 40
              ? "D"
              : "F";
  const validStructure = !issues.some(
    (i) =>
      i.code === "invalid-json" ||
      i.code === "missing-resource-type" ||
      i.code === "bundle-missing-type" ||
      i.code === "dangling-bundle-reference",
  );
  const hipaaCompliant = issues.length === 0;

  return {
    validStructure,
    hipaaCompliant,
    resourceType: rootType || "Unknown",
    entryCount: resources.length,
    score,
    grade,
    issues,
  };
}
