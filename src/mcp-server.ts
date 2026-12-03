import readline from "node:readline";
import {
  APP_VERSION,
  deidentify,
  listRules,
  reidentify,
  scan,
  validateFhirHipaa,
} from "./index.js";
import type { DeidentifyMode, InputFormat, JurisdictionProfile, TokenVaultData } from "./types.js";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

export const MCP_TOOLS = [
  {
    name: "phiguard_scan",
    description:
      "Scan clinical text, FHIR R4/R5 JSON, HL7 v2.x, or Vietnam MOH QD 4750 XML for unredacted PHI without modifying input.",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string", description: "Clinical text, FHIR JSON, HL7v2, or XML payload" },
        profile: {
          type: "string",
          enum: ["hipaa", "vn-byt", "jp-appi", "all"],
          description: "Compliance profile (default: all)",
        },
        format: {
          type: "string",
          enum: [
            "auto",
            "text",
            "fhir",
            "fhir-ndjson",
            "hl7v2",
            "cda",
            "ncpdp",
            "x12",
            "astm",
            "odm",
            "omop",
            "openehr",
            "e2b",
            "phenopacket",
            "dataset-json",
            "redcap",
            "vcf",
            "ped",
            "sam",
            "atna",
            "beacon",
            "edifact",
            "maf",
            "mztab",
            "bioc",
            "i2b2",
            "sdrf",
            "mzid",
            "mzml",
            "pepxml",
            "mgf",
            "mzxml",
            "protxml",
            "gff3",
            "vn-xml",
            "csv",
          ],
          description: "Input format override (default: auto)",
        },
      },
      required: ["content"],
    },
  },
  {
    name: "phiguard_deidentify",
    description:
      "De-identify or pseudonymize clinical payloads (FHIR R4/R5 preserving References, HL7v2, HL7 C-CDA XML, IHE ATNA AuditMessage XML, NCPDP SCRIPT XML, ASC X12N, ASTM LIS2-A2, CDISC ODM-XML, CDISC Dataset-JSON v1.1, REDCap JSON, GA4GH VCF v4.x, PLINK/LINKAGE .ped, GA4GH SAM alignment, OHDSI OMOP CDM v5.4, openEHR Canonical JSON, ICH E2B ICSR, GA4GH Phenopackets v2, VN XML4750 incl. Base64 NOIDUNGFILE, CSV/TSV, or text) and return a signed TokenVault.",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string" },
        profile: { type: "string", enum: ["hipaa", "vn-byt", "jp-appi", "all"] },
        mode: { type: "string", enum: ["redact", "pseudonymize", "date-shift"] },
        format: {
          type: "string",
          enum: [
            "auto",
            "text",
            "fhir",
            "fhir-ndjson",
            "hl7v2",
            "cda",
            "ncpdp",
            "x12",
            "astm",
            "odm",
            "omop",
            "openehr",
            "e2b",
            "phenopacket",
            "dataset-json",
            "redcap",
            "vcf",
            "ped",
            "sam",
            "atna",
            "beacon",
            "edifact",
            "maf",
            "mztab",
            "bioc",
            "i2b2",
            "sdrf",
            "mzid",
            "mzml",
            "pepxml",
            "mgf",
            "mzxml",
            "protxml",
            "gff3",
            "vn-xml",
            "csv",
          ],
        },
        secret: {
          type: "string",
          description: "HMAC key for deterministic date shifting & vault signing",
        },
      },
      required: ["content"],
    },
  },
  {
    name: "phiguard_reidentify",
    description:
      "Restore original values inside pseudonymized text using a TokenVault JSON object (verifying HMAC integrity if secret is supplied).",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string" },
        vault: { type: "object" },
        secret: { type: "string" },
      },
      required: ["content", "vault"],
    },
  },
  {
    name: "phiguard_validate_fhir",
    description:
      "Validate HL7 FHIR R4/R5 JSON structure, local Bundle Reference integrity, and HIPAA Safe Harbor compliance.",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string", description: "FHIR JSON document or Bundle" },
        profile: { type: "string", enum: ["hipaa", "vn-byt", "jp-appi", "all"] },
      },
      required: ["content"],
    },
  },
  {
    name: "phiguard_rules",
    description:
      "List built-in PHI compliance detectors filtered optionally by jurisdiction profile.",
    inputSchema: {
      type: "object",
      properties: {
        profile: { type: "string", enum: ["hipaa", "vn-byt", "jp-appi", "all"] },
      },
    },
  },
] as const;

export function handleMcpRequest(req: JsonRpcRequest): JsonRpcResponse | null {
  const id = req.id ?? null;

  if (req.method === "notifications/initialized" || req.method === "initialized") {
    return null;
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "phiguard", version: APP_VERSION },
      },
    };
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const name = String(params.name ?? "");
    const args = (params.arguments as Record<string, unknown>) ?? {};

    try {
      let payload: unknown;
      if (name === "phiguard_scan") {
        payload = scan(String(args.content ?? ""), {
          profile: (args.profile as JurisdictionProfile) ?? "all",
          format: (args.format as InputFormat) ?? "auto",
        });
      } else if (name === "phiguard_deidentify") {
        payload = deidentify(String(args.content ?? ""), {
          profile: (args.profile as JurisdictionProfile) ?? "all",
          mode: (args.mode as DeidentifyMode) ?? "pseudonymize",
          format: (args.format as InputFormat) ?? "auto",
          secret: typeof args.secret === "string" ? args.secret : undefined,
        });
      } else if (name === "phiguard_reidentify") {
        const restored = reidentify(
          String(args.content ?? ""),
          args.vault as TokenVaultData,
          typeof args.secret === "string" ? args.secret : undefined,
        );
        payload = { output: restored };
      } else if (name === "phiguard_validate_fhir") {
        payload = validateFhirHipaa(
          String(args.content ?? ""),
          (args.profile as JurisdictionProfile) ?? "hipaa",
        );
      } else if (name === "phiguard_rules") {
        const profile = (args.profile as JurisdictionProfile) ?? "all";
        payload = { profile, rules: listRules(profile) };
      } else {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown MCP tool: ${name}` },
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: err instanceof Error ? err.message : String(err),
            },
          ],
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

export function startMcpServer(): void {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Number.POSITIVE_INFINITY,
  });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const resp = handleMcpRequest(req);
      if (resp) {
        process.stdout.write(`${JSON.stringify(resp)}\n`);
      }
    } catch (err) {
      const errResp: JsonRpcResponse = {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32700,
          message: err instanceof Error ? err.message : "Invalid JSON-RPC payload",
        },
      };
      process.stdout.write(`${JSON.stringify(errResp)}\n`);
    }
  });
}
