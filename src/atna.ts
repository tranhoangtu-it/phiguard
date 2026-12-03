import { base64ToUtf8, utf8ToBase64 } from "./crypto-lite.js";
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

export interface AtnaProcessOptions {
  subjectId?: string;
  shiftDays?: number;
  referenceYear?: number;
  capAgeOver89?: boolean;
}

interface AtnaContext {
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
}

const REG_REF = "HIPAA §164.312(b) / IHE ITI-20 ATNA AuditMessage";

function isAlreadyRedactedValue(value: string): boolean {
  const trimmed = value.trim();
  return !trimmed || /^\[[A-Z0-9_]+\](?:\.[A-Za-z0-9.]+)?$/.test(trimmed);
}

function recordAtnaFinding(
  ctx: AtnaContext,
  opts: {
    ruleId: string;
    ruleName: string;
    category: PhiCategory;
    severity: Severity;
    value: string;
    replacement: string;
    offset: number;
  },
): void {
  const { line, column } = getLineAndColumn(ctx.sourceText, opts.offset);
  ctx.findings.push({
    ruleId: opts.ruleId,
    ruleName: opts.ruleName,
    category: opts.category,
    severity: opts.severity,
    maskedValue: maskPhiValue(opts.value),
    replacement: opts.replacement,
    start: opts.offset,
    end: opts.offset + opts.value.length,
    line,
    column,
    regulationRef: REG_REF,
  });
}

function mapAtnaIdentifier(
  category: PhiCategory,
  rawVal: string,
  ruleId: string,
  ruleName: string,
  severity: Severity,
  offset: number,
  ctx: AtnaContext,
): string {
  const trimmed = rawVal.trim();
  if (!trimmed || isAlreadyRedactedValue(trimmed)) return rawVal;

  // Preserve FHIR resource prefix like "Patient/PAT-1001" while pseudonymizing the trailing ID
  const slashIdx = trimmed.indexOf("/");
  if (
    slashIdx > 0 &&
    /^(?:Patient|Practitioner|Encounter|Person)$/i.test(trimmed.slice(0, slashIdx))
  ) {
    const prefix = trimmed.slice(0, slashIdx + 1);
    const idPart = trimmed.slice(slashIdx + 1);
    if (!idPart || isAlreadyRedactedValue(idPart)) return rawVal;
    const mappedId = ctx.idMap.get(idPart) ?? ctx.vault.getToken(category, idPart, ctx.mode);
    ctx.idMap.set(idPart, mappedId);
    const fullRep = `${prefix}${mappedId}`;
    ctx.idMap.set(trimmed, fullRep);
    recordAtnaFinding(ctx, {
      ruleId,
      ruleName,
      category,
      severity,
      value: idPart,
      replacement: mappedId,
      offset: offset + slashIdx + 1,
    });
    return fullRep;
  }

  const existing = ctx.idMap.get(trimmed);
  const replacement = existing ?? ctx.vault.getToken(category, trimmed, ctx.mode);
  ctx.idMap.set(trimmed, replacement);
  recordAtnaFinding(ctx, {
    ruleId,
    ruleName,
    category,
    severity,
    value: trimmed,
    replacement,
    offset,
  });
  return replacement;
}

function transformAtnaDateTime(rawDt: string, offset: number, ctx: AtnaContext): string {
  const trimmed = rawDt.trim();
  if (!trimmed || isAlreadyRedactedValue(trimmed) || /^1900(?:-01-01)?/.test(trimmed)) {
    return rawDt;
  }
  const match = trimmed.match(/^(\d{4}-\d{2}-\d{2})(.*)$/);
  if (!match) return rawDt;
  const datePart = match[1] ?? "";
  const suffix = match[2] ?? "";

  let replacement: string;
  if (ctx.mode === "pseudonymize") {
    replacement = ctx.vault.getToken("DATE", trimmed, ctx.mode);
  } else if (ctx.mode === "redact") {
    replacement = datePart.slice(0, 4);
  } else {
    const shifted = shiftIsoDate(
      datePart,
      {
        shiftDays: ctx.shiftDays,
        referenceYear: ctx.referenceYear,
        capAgeOver89: ctx.capAgeOver89,
      },
      false,
    );
    replacement = suffix ? `${shifted}${suffix}` : shifted;
  }

  recordAtnaFinding(ctx, {
    ruleId: "atna-event-datetime",
    ruleName: "ATNA EventDateTime",
    category: "DATE",
    severity: "high",
    value: trimmed,
    replacement,
    offset,
  });
  return replacement;
}

function scrubKnownAndFreeText(text: string, offset: number, ctx: AtnaContext): string {
  let out = text;
  for (const [rawId, rep] of ctx.idMap.entries()) {
    if (!rawId || !out.includes(rawId)) continue;
    const idx = out.indexOf(rawId);
    recordAtnaFinding(ctx, {
      ruleId: "atna-query-identifier",
      ruleName: "ATNA Embedded Identifier",
      category: "MRN",
      severity: "high",
      value: rawId,
      replacement: rep,
      offset: offset + Math.max(0, idx),
    });
    out = out.split(rawId).join(rep);
  }
  const scanned = scanAndDeidentifyText(out, {
    profile: ctx.profile,
    mode: ctx.mode,
    vault: ctx.vault,
    shiftDays: ctx.shiftDays,
    referenceYear: ctx.referenceYear,
    capAgeOver89: ctx.capAgeOver89,
  });
  for (const f of scanned.findings) {
    const { line, column } = getLineAndColumn(ctx.sourceText, offset + f.start);
    ctx.findings.push({
      ...f,
      start: offset + f.start,
      end: offset + f.end,
      line,
      column,
    });
  }
  return scanned.output;
}

function hasBinaryControlChars(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 0 && code <= 8) || (code >= 14 && code <= 31) || code === 0xfffd) {
      return true;
    }
  }
  return false;
}

function tryScrubBase64Text(rawB64: string, offset: number, ctx: AtnaContext): string {
  const trimmed = rawB64.trim();
  if (!trimmed || trimmed.length % 4 !== 0 || !/^[A-Za-z0-9+/=]+$/.test(trimmed)) {
    return rawB64;
  }
  let decoded = "";
  try {
    decoded = base64ToUtf8(trimmed);
  } catch {
    return rawB64;
  }
  if (!decoded || hasBinaryControlChars(decoded)) {
    return rawB64;
  }
  const scrubbed = scrubKnownAndFreeText(decoded, offset, ctx);
  if (scrubbed === decoded) return rawB64;
  return utf8ToBase64(scrubbed);
}

/**
 * Returns true if input is an IHE ATNA / DICOM AuditMessage XML document.
 */
export function isAtnaAuditXml(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed.startsWith("<")) return false;
  return (
    /<(?:[a-z0-9_-]+:)?AuditMessage\b/i.test(trimmed) &&
    (/<EventIdentification\b/i.test(trimmed) ||
      /<ActiveParticipant\b/i.test(trimmed) ||
      /<ParticipantObjectIdentification\b/i.test(trimmed))
  );
}

/**
 * De-identifies IHE ATNA AuditMessage XML logs (EventDateTime, ActiveParticipant UserID/IP,
 * AuditSource, ParticipantObjectID/Name, Base64 ParticipantObjectQuery & Detail) while
 * preserving audit event codes, action codes, outcomes, and role taxonomies.
 */
export function processAtnaAuditXml(
  input: string,
  profile: JurisdictionProfile,
  mode: DeidentifyMode,
  secret: string,
  vault: TokenVault,
  options: AtnaProcessOptions = {},
): { output: string; findings: PhiFinding[] } {
  const referenceYear = options.referenceYear ?? new Date().getUTCFullYear();
  const capAgeOver89 = options.capAgeOver89 ?? true;
  const subjectKey = options.subjectId ?? "atna-audit";
  const shiftDays = options.shiftDays ?? deriveShiftDays(secret, subjectKey);
  if (mode === "date-shift") {
    vault.recordDateShift(subjectKey, shiftDays);
  }

  const ctx: AtnaContext = {
    sourceText: input,
    profile,
    mode,
    secret,
    shiftDays,
    referenceYear,
    capAgeOver89,
    vault,
    findings: [],
    idMap: new Map<string, string>(),
  };

  let out = input;

  // 1. ParticipantObjectIdentification IDs first so embedded Query values reuse the same tokens
  out = out.replace(
    /(<ParticipantObjectIdentification\b[^>]*>)([\s\S]*?)(<\/ParticipantObjectIdentification>)/gi,
    (fullBlock, openTag: string, inner: string, closeTag: string, blockOffset: number) => {
      const isPerson = /\bParticipantObjectTypeCode="1"/i.test(openTag);
      const nextOpen = openTag.replace(
        /\bParticipantObjectID="([^"]*)"/i,
        (attrFull, rawId: string, attrOff: number) => {
          const rep = mapAtnaIdentifier(
            isPerson ? "MRN" : "ACCOUNT",
            rawId,
            "atna-participant-object-id",
            "ATNA ParticipantObjectID",
            isPerson ? "critical" : "high",
            blockOffset + attrOff + attrFull.indexOf(rawId),
            ctx,
          );
          return `ParticipantObjectID="${rep}"`;
        },
      );

      let nextInner = inner.replace(
        /(<ParticipantObjectName>)([\s\S]*?)(<\/ParticipantObjectName>)/gi,
        (elFull, elOpen: string, nameVal: string, elClose: string, elOff: number) => {
          const trimmed = nameVal.trim();
          if (!trimmed || isAlreadyRedactedValue(trimmed)) return elFull;
          const rep = isPerson
            ? ctx.vault.getToken("PATIENT_NAME", trimmed, mode)
            : scrubKnownAndFreeText(
                trimmed,
                blockOffset + openTag.length + elOff + elOpen.length,
                ctx,
              );
          if (isPerson) {
            recordAtnaFinding(ctx, {
              ruleId: "atna-participant-object-name",
              ruleName: "ATNA ParticipantObjectName",
              category: "PATIENT_NAME",
              severity: "critical",
              value: trimmed,
              replacement: rep,
              offset: blockOffset + openTag.length + elOff + elOpen.length,
            });
          }
          return `${elOpen}${rep}${elClose}`;
        },
      );

      nextInner = nextInner.replace(
        /(<ParticipantObjectDetail\b[^>]*\bvalue=")([^"]*)("[^>]*\/?>)/gi,
        (detFull, detPre: string, b64Val: string, detPost: string, detOff: number) => {
          const nextB64 = tryScrubBase64Text(
            b64Val,
            blockOffset + openTag.length + detOff + detPre.length,
            ctx,
          );
          if (nextB64 !== b64Val) {
            recordAtnaFinding(ctx, {
              ruleId: "atna-participant-detail-b64",
              ruleName: "ATNA Base64 ParticipantObjectDetail",
              category: "MRN",
              severity: "high",
              value: b64Val,
              replacement: nextB64,
              offset: blockOffset + openTag.length + detOff + detPre.length,
            });
          }
          return `${detPre}${nextB64}${detPost}`;
        },
      );

      nextInner = nextInner.replace(
        /(<ParticipantObjectQuery>)([\s\S]*?)(<\/ParticipantObjectQuery>)/gi,
        (qFull, qOpen: string, b64Query: string, qClose: string, qOff: number) => {
          const nextB64 = tryScrubBase64Text(
            b64Query,
            blockOffset + openTag.length + qOff + qOpen.length,
            ctx,
          );
          if (nextB64 !== b64Query) {
            recordAtnaFinding(ctx, {
              ruleId: "atna-participant-query-b64",
              ruleName: "ATNA Base64 ParticipantObjectQuery",
              category: "MRN",
              severity: "high",
              value: b64Query,
              replacement: nextB64,
              offset: blockOffset + openTag.length + qOff + qOpen.length,
            });
          }
          return `${qOpen}${nextB64}${qClose}`;
        },
      );

      return `${nextOpen}${nextInner}${closeTag}`;
    },
  );

  // 2. EventIdentification EventDateTime
  out = out.replace(
    /(<EventIdentification\b[^>]*\bEventDateTime=")([^"]*)(")/gi,
    (_full, pre: string, dtVal: string, post: string, matchOffset: number) => {
      const nextDt = transformAtnaDateTime(dtVal, matchOffset + pre.length, ctx);
      return `${pre}${nextDt}${post}`;
    },
  );

  // 3. ActiveParticipant user IDs, names & IP/network hostnames
  out = out.replace(/<ActiveParticipant\b[^>]*>/gi, (tag, tagOffset: number) => {
    let nextTag = tag;
    nextTag = nextTag.replace(
      /\b(UserID|AlternativeUserID|UserName|NetworkAccessPointID)="([^"]*)"/gi,
      (attrFull, attrName: string, attrVal: string, attrOff: number) => {
        const lower = attrName.toLowerCase();
        const cat: PhiCategory =
          lower === "networkaccesspointid"
            ? "IP_ADDRESS"
            : lower === "username"
              ? "PRACTITIONER_NAME"
              : "ACCOUNT";
        const sev: Severity = lower === "networkaccesspointid" ? "medium" : "high";
        const rep = mapAtnaIdentifier(
          cat,
          attrVal,
          `atna-${lower}`,
          `ATNA ActiveParticipant ${attrName}`,
          sev,
          tagOffset + attrOff + attrFull.indexOf(attrVal),
          ctx,
        );
        return `${attrName}="${rep}"`;
      },
    );
    return nextTag;
  });

  // 4. AuditSourceIdentification facility IDs
  out = out.replace(/<AuditSourceIdentification\b[^>]*>/gi, (tag, tagOffset: number) => {
    return tag.replace(
      /\b(AuditSourceID|AuditEnterpriseSiteID)="([^"]*)"/gi,
      (attrFull, attrName: string, attrVal: string, attrOff: number) => {
        const rep = mapAtnaIdentifier(
          "FACILITY_NAME",
          attrVal,
          `atna-${attrName.toLowerCase()}`,
          `ATNA ${attrName}`,
          "medium",
          tagOffset + attrOff + attrFull.indexOf(attrVal),
          ctx,
        );
        return `${attrName}="${rep}"`;
      },
    );
  });

  return {
    output: out,
    findings: ctx.findings,
  };
}

export const SAMPLE_ATNA = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  "<AuditMessage>",
  '  <EventIdentification EventActionCode="R" EventDateTime="2026-04-18T14:25:10Z" EventOutcomeIndicator="0">',
  '    <EventID code="110112" codeSystemName="DCM" displayName="Query"/>',
  '    <EventTypeCode code="ITI-9" codeSystemName="IHE Transactions" displayName="PIX Query"/>',
  "  </EventIdentification>",
  '  <ActiveParticipant UserID="dr.elena.vance@hospital.org" AlternativeUserID="clinician-409" UserName="Dr. Elena Vance" UserIsRequestor="true" NetworkAccessPointTypeCode="2" NetworkAccessPointID="10.24.88.19">',
  '    <RoleIDCode code="110153" codeSystemName="DCM" displayName="Source Role ID"/>',
  "  </ActiveParticipant>",
  '  <AuditSourceIdentification AuditSourceID="Metro-General-EHR" AuditEnterpriseSiteID="Oncology-Wing-East">',
  '    <AuditSourceTypeCode code="4"/>',
  "  </AuditSourceIdentification>",
  '  <ParticipantObjectIdentification ParticipantObjectTypeCode="1" ParticipantObjectTypeCodeRole="1" ParticipantObjectID="Patient/PAT-77891">',
  '    <ParticipantObjectIDTypeCode code="2" codeSystemName="RFC-3881" displayName="Patient Number"/>',
  "    <ParticipantObjectName>Sarah Connor</ParticipantObjectName>",
  `    <ParticipantObjectQuery>${utf8ToBase64("GET /fhir/Patient/PAT-77891?birthdate=1965-05-12")}</ParticipantObjectQuery>`,
  "  </ParticipantObjectIdentification>",
  "</AuditMessage>",
].join("\n");
