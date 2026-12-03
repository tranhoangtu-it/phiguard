import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { PLAYGROUND_PRESETS } from "../src/browser.js";
import { getGuardStatus, installGuards } from "../src/guard.js";
import {
  APP_VERSION,
  base64ToUtf8,
  buildMultiFileReport,
  deidentify,
  deriveShiftDays,
  detectInputFormat,
  evaluatePreToolUsePayload,
  formatComplianceBadgeMarkdown,
  formatScanJson,
  formatScanJunit,
  formatScanMarkdown,
  formatScanSarif,
  generalizeHipaaZip,
  hmacSha256Hex,
  isValidDea,
  isValidJapanMyNumber,
  isValidMedicareMbi,
  isValidNpi,
  isValidSsn,
  isValidVietnamBhyt,
  isValidVietnamCccd,
  listRules,
  maskPhiValue,
  reidentify,
  scan,
  sha256Hex,
  shiftCompactDate,
  shiftIsoDate,
  utf8ToBase64,
  validateFhirHipaa,
  verifyVaultIntegrity,
} from "../src/index.js";
import { handleMcpRequest } from "../src/mcp-server.js";

describe("phiguard core cryptography & checksum validators", () => {
  it("computes standard SHA-256 & HMAC-SHA256 digests cleanly with UTF-8 Base64", () => {
    expect(sha256Hex("abc")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    expect(hmacSha256Hex("key", "The quick brown fox jumps over the lazy dog")).toBe(
      "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
    );
    const vnSample = "Bệnh nhân: Nguyễn Thị Minh Châu — BHYT DN4792612345678";
    expect(base64ToUtf8(utf8ToBase64(vnSample))).toBe(vnSample);
  });

  it("validates US NPI, DEA, SSN, Medicare MBI, Japan MyNumber, Vietnam BHYT & CCCD", () => {
    expect(isValidNpi("1234567893")).toBe(true);
    expect(isValidNpi("1234567890")).toBe(false);
    expect(isValidNpi("9234567893")).toBe(false);

    expect(isValidDea("AB1234563")).toBe(true);
    expect(isValidDea("AB1234564")).toBe(false);

    expect(isValidSsn("123-45-6789")).toBe(true);
    expect(isValidSsn("000-45-6789")).toBe(false);
    expect(isValidSsn("666-45-6789")).toBe(false);
    expect(isValidSsn("912-45-6789")).toBe(false);

    expect(isValidMedicareMbi("3EG4-TE5-MK72")).toBe(true);
    expect(isValidMedicareMbi("0EG4-TE5-MK72")).toBe(false);
    expect(isValidMedicareMbi("3SL4-TE5-MK72")).toBe(false);

    expect(isValidJapanMyNumber("123456789018")).toBe(true);
    expect(isValidJapanMyNumber("123456789019")).toBe(false);

    expect(isValidVietnamCccd("079188012345")).toBe(true);
    expect(isValidVietnamCccd("000188012345")).toBe(false);
    expect(isValidVietnamCccd("099188012345")).toBe(false);

    expect(isValidVietnamBhyt("DN4792612345678")).toBe(true);
    expect(isValidVietnamBhyt("ZZ4792612345678")).toBe(false);
    expect(isValidVietnamBhyt("DN9792612345678")).toBe(false);
  });

  it("applies exact 17 HIPAA Safe Harbor restricted ZIP-3 prefixes", () => {
    expect(generalizeHipaaZip("83001")).toBe("00000");
    expect(generalizeHipaaZip("03609")).toBe("00000");
    expect(generalizeHipaaZip("55612-1234")).toBe("00000");
    expect(generalizeHipaaZip("94108-4510")).toBe("94100");
    expect(generalizeHipaaZip("78701")).toBe("78700");
  });
});

describe("phiguard deterministic date shifting & TokenVault HMAC", () => {
  it("preserves exact clinical interval differences and caps ages >89 in Safe Harbor mode", () => {
    const shift = deriveShiftDays("unit-test-secret", "pat-1001");
    expect(Math.abs(shift)).toBeGreaterThanOrEqual(30);
    expect(Math.abs(shift)).toBeLessThanOrEqual(365);

    const admit = shiftIsoDate("2026-03-01", { shiftDays: shift, referenceYear: 2026 });
    const discharge = shiftIsoDate("2026-03-05", { shiftDays: shift, referenceYear: 2026 });
    const diffDays = (Date.parse(discharge) - Date.parse(admit)) / (24 * 60 * 60 * 1000);
    expect(diffDays).toBe(4);

    expect(
      shiftIsoDate(
        "1932-08-14",
        { shiftDays: shift, referenceYear: 2026, capAgeOver89: true },
        true,
      ),
    ).toBe("1900");
    expect(
      shiftCompactDate(
        "19320814",
        { shiftDays: shift, referenceYear: 2026, capAgeOver89: true },
        true,
      ),
    ).toBe("19000101");
  });

  it("maintains consistent entity coreference tokens, verifies HMAC, and restores cleanly", () => {
    const note = [
      "Patient: Alice Carter",
      "SSN: 123-45-6789",
      "Ordering Physician: Dr. Emily Brooks (NPI: 1234567893)",
      "Follow-up note for Patient: Alice Carter.",
    ].join("\n");

    const res = deidentify(note, {
      profile: "hipaa",
      mode: "pseudonymize",
      secret: "vault-secret-key",
    });

    expect(res.output).not.toContain("Alice Carter");
    expect(res.output).not.toContain("123-45-6789");
    expect(res.output).not.toContain("1234567893");
    expect(res.output.match(/\[PATIENT_01\]/g)).toHaveLength(2);
    expect(res.output).toContain("[PRACTITIONER_01]");

    expect(verifyVaultIntegrity(res.vault, "vault-secret-key")).toBe(true);
    expect(verifyVaultIntegrity(res.vault, "wrong-secret")).toBe(false);

    expect(() => reidentify(res.output, res.vault, "wrong-secret")).toThrow(
      /HMAC integrity verification failed/,
    );

    const restored = reidentify(res.output, res.vault, "vault-secret-key");
    expect(restored).toBe(note);
  });
});

function getPreset(id: string): string {
  const found = PLAYGROUND_PRESETS.find((p) => p.id === id);
  if (!found) {
    throw new Error(`Missing playground preset: ${id}`);
  }
  return found.content;
}

describe("phiguard FHIR R4 Bundle AST, HL7 v2.x & Vietnam MOH QD 4750 XML", () => {
  it("rewrites FHIR Bundle References consistently, scrubs text.div & ZIP-3, and passes Safe Harbor validation", () => {
    const rawBundle = getPreset("fhir-r4");
    expect(detectInputFormat(rawBundle)).toBe("fhir");

    const valBefore = validateFhirHipaa(rawBundle, "hipaa");
    expect(valBefore.validStructure).toBe(true);
    expect(valBefore.hipaaCompliant).toBe(false);
    expect(valBefore.issues.length).toBeGreaterThanOrEqual(5);

    const res = deidentify(rawBundle, {
      profile: "hipaa",
      mode: "pseudonymize",
      secret: "fhir-secret",
    });

    const parsed = JSON.parse(res.output) as {
      entry: Array<{ resource: Record<string, unknown> }>;
    };
    const patient = parsed.entry[0]?.resource;
    const encounter = parsed.entry[1]?.resource;
    expect(patient?.id).toMatch(/^pat-/);
    expect((encounter?.subject as { reference?: string })?.reference).toBe(
      `Patient/${String(patient?.id)}`,
    );
    expect(patient?.birthDate).toBe("1900");
    expect((patient?.address as Array<{ postalCode?: string }>)?.[0]?.postalCode).toBe("00000");
    expect(String((patient?.text as { div?: string })?.div)).not.toContain("Eleanor Vance");
    expect(String((patient?.text as { div?: string })?.div)).not.toContain("123-45-6789");

    const valAfter = validateFhirHipaa(res.output, "hipaa");
    expect(valAfter.validStructure).toBe(true);
    expect(valAfter.hipaaCompliant).toBe(true);
    expect(valAfter.score).toBe(100);
    expect(valAfter.grade).toBe("A+");
  });

  it("de-identifies HL7 FHIR Bulk Data NDJSON while rewriting cross-line references cleanly", () => {
    const bulkNdjson = [
      JSON.stringify({
        resourceType: "Patient",
        id: "pat-bulk-1",
        name: [{ family: "Nguyen", given: ["An"] }],
        identifier: [{ system: "http://hl7.org/fhir/sid/us-ssn", value: "123-45-6789" }],
        birthDate: "1982-04-12",
        address: [{ postalCode: "83001" }],
      }),
      JSON.stringify({
        resourceType: "Encounter",
        id: "enc-bulk-1",
        status: "finished",
        subject: { reference: "Patient/pat-bulk-1", display: "An Nguyen" },
        period: { start: "2026-04-01T08:00:00Z", end: "2026-04-03T11:30:00Z" },
      }),
      JSON.stringify({
        resourceType: "Observation",
        id: "obs-bulk-1",
        status: "final",
        subject: { reference: "Patient/pat-bulk-1" },
        encounter: { reference: "Encounter/enc-bulk-1" },
        effectiveDateTime: "2026-04-02T09:15:00Z",
      }),
    ].join("\n");

    expect(detectInputFormat(bulkNdjson)).toBe("fhir-ndjson");
    const res = deidentify(bulkNdjson, {
      profile: "hipaa",
      mode: "pseudonymize",
      secret: "ndjson-secret",
    });
    expect(res.format).toBe("fhir-ndjson");

    const lines = res.output.trim().split("\n");
    expect(lines).toHaveLength(3);

    const pat = JSON.parse(lines[0] ?? "{}") as {
      id: string;
      birthDate: string;
      address: Array<{ postalCode: string }>;
    };
    const enc = JSON.parse(lines[1] ?? "{}") as {
      id: string;
      subject: { reference: string };
    };
    const obs = JSON.parse(lines[2] ?? "{}") as {
      subject: { reference: string };
      encounter: { reference: string };
    };

    expect(pat.id).toMatch(/^pat-/);
    expect(pat.birthDate).toBe("1982");
    expect(pat.address[0]?.postalCode).toBe("00000");
    expect(enc.id).toMatch(/^enc-/);
    expect(enc.subject.reference).toBe(`Patient/${pat.id}`);
    expect(obs.subject.reference).toBe(`Patient/${pat.id}`);
    expect(obs.encounter.reference).toBe(`Encounter/${enc.id}`);

    const after = scan(res.output, { profile: "hipaa" });
    expect(after.format).toBe("fhir-ndjson");
    expect(after.summary.totalFindings).toBe(0);
    expect(after.summary.score).toBe(100);
    expect(after.summary.grade).toBe("A+");
  });

  it("scrubs Base64 clinical Attachment.data in FHIR DocumentReference while preserving binary attachments", () => {
    const notePayload = "Patient: Lucas Bennett | SSN: 123-45-6789 | Phone: (415) 555-0198";
    const hl7Payload =
      "MSH|^~\\&|EHR|HOSP|LAB|CENTRAL|202605011200||ORU^R01|M1|P|2.5\nPID|1||MRN-7712||Bennett^Lucas||19850109|M|||12 Oak St^^Austin^TX^78701||512-555-0199|||||ACCT-1|123-45-6789";
    const docRef = JSON.stringify({
      resourceType: "DocumentReference",
      id: "doc-att-1",
      status: "current",
      subject: { reference: "Patient/pat-att-1", display: "Lucas Bennett" },
      content: [
        {
          attachment: {
            contentType: "text/plain",
            data: utf8ToBase64(notePayload),
          },
        },
        {
          attachment: {
            contentType: "application/hl7-v2",
            data: utf8ToBase64(hl7Payload),
          },
        },
        {
          attachment: {
            contentType: "image/png",
            data: "iVBORw0KGgo=",
          },
        },
      ],
    });

    const beforeVal = validateFhirHipaa(docRef, "hipaa");
    expect(beforeVal.hipaaCompliant).toBe(false);
    expect(beforeVal.issues.some((i) => i.code === "unredacted-attachment-data")).toBe(true);

    const res = deidentify(docRef, { profile: "hipaa", mode: "pseudonymize", secret: "att-key" });
    const parsed = JSON.parse(res.output) as {
      content: Array<{ attachment: { contentType: string; data: string } }>;
    };
    const decodedNote = base64ToUtf8(parsed.content[0]?.attachment.data ?? "");
    const decodedHl7 = base64ToUtf8(parsed.content[1]?.attachment.data ?? "");
    expect(decodedNote).not.toContain("Lucas Bennett");
    expect(decodedNote).not.toContain("123-45-6789");
    expect(decodedNote).toContain("[PATIENT_01]");
    expect(decodedHl7).not.toContain("Bennett^Lucas");
    expect(decodedHl7).not.toContain("123-45-6789");
    expect(parsed.content[2]?.attachment.data).toBe("iVBORw0KGgo=");

    const afterVal = validateFhirHipaa(res.output, "hipaa");
    expect(afterVal.hipaaCompliant).toBe(true);
    expect(afterVal.score).toBe(100);
    expect(afterVal.grade).toBe("A+");
  });

  it("de-identifies HL7 v2.5 ADT^A01 while preserving MSH encoding delimiters and segment field alignment", () => {
    const hl7 = getPreset("hl7v2");
    expect(detectInputFormat(hl7)).toBe("hl7v2");

    const res = deidentify(hl7, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "hl7-secret",
    });

    const lines = res.output.split("\n");
    expect(lines[0]).toMatch(/^MSH\|\^~\\&\|/);
    expect(lines[1]?.split("|")[5]).toBe("[PATIENT_01]");
    expect(lines[1]?.split("|")[19]).toBe("[SSN_01]");
    expect(lines[1]?.split("|").length).toBe(hl7.split("\n")[1]?.split("|").length);
    expect(res.output).not.toContain("Miller^Sarah");
    expect(res.output).not.toContain("123-45-6789");
    expect(res.output).not.toContain("94108");
    expect(res.output).toContain("94100");
  });

  it("de-identifies Vietnam MOH QD 4750 XML including Base64-wrapped NOIDUNGFILE blocks", () => {
    const vnXml = getPreset("vn-xml");
    expect(detectInputFormat(vnXml)).toBe("vn-xml");

    const beforeScan = scan(vnXml, { profile: "vn-byt" });
    expect(beforeScan.summary.totalFindings).toBeGreaterThanOrEqual(8);

    const res = deidentify(vnXml, {
      profile: "vn-byt",
      mode: "pseudonymize",
      secret: "vn-4750-secret",
    });

    const match = res.output.match(/<NOIDUNGFILE>([\s\S]*?)<\/NOIDUNGFILE>/);
    const b64Payload = match?.[1]?.trim() ?? "";
    expect(b64Payload.length).toBeGreaterThan(0);
    const decodedInner = base64ToUtf8(b64Payload);
    expect(decodedInner).not.toContain("Nguyen Thi Minh Chau");
    expect(decodedInner).not.toContain("DN4792612345678");
    expect(decodedInner).not.toContain("079188012345");
    expect(decodedInner).toContain("[PATIENT_01]");
    expect(decodedInner).toContain("[BHYT_01]");
    expect(decodedInner).toContain("[CCCD_01]");
    expect(decodedInner).toContain("19880101");

    const afterScan = scan(res.output, { profile: "vn-byt" });
    expect(afterScan.summary.totalFindings).toBe(0);
    expect(afterScan.summary.score).toBe(100);
  });

  it("detects & de-identifies Japan APPI / MyNumber clinical notes", () => {
    const jpText = getPreset("jp-appi");
    const res = deidentify(jpText, {
      profile: "jp-appi",
      mode: "pseudonymize",
      secret: "jp-secret",
    });
    expect(res.findings.length).toBeGreaterThanOrEqual(7);
    expect(res.output).not.toContain("123456789018");
    expect(res.output).not.toContain("100-0005");
    expect(res.output).not.toContain("佐藤 健太");
    expect(res.output).toContain("[MYNUMBER_01]");
    expect(res.output).toContain("[PATIENT_01]");
  });
});

describe("phiguard reporters, MCP JSON-RPC 2.0 & CLI integration", () => {
  it("formats JSON, SARIF 2.1.0, Markdown (with summaryOnly), and JUnit XML without leaking raw PHI", () => {
    const soapText = getPreset("soap-note");
    const res = scan(soapText, { profile: "hipaa" });
    const report = buildMultiFileReport(
      [{ file: "notes/soap|discharge.txt", summary: res.summary, findings: res.findings }],
      "hipaa",
    );

    const jsonOut = formatScanJson(report);
    expect(jsonOut).not.toContain("456-78-9012");
    expect(jsonOut).not.toContain("Robert Carter");

    const sarif = JSON.parse(formatScanSarif(report, listRules("hipaa"))) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } }; results: unknown[] }>;
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.tool.driver.name).toBe("phiguard");
    expect(sarif.runs[0]?.results.length).toBe(res.findings.length);

    const mdFull = formatScanMarkdown(report);
    expect(mdFull).toContain("## phiguard Clinical Compliance & PHI Scan Report");
    expect(mdFull).toContain("notes/soap\\|discharge.txt");
    expect(mdFull).not.toContain("456-78-9012");

    const mdSummary = formatScanMarkdown(report, { summaryOnly: true });
    expect(mdSummary).toContain("- **Compliance Score:**");
    expect(mdSummary).not.toContain("| File | Format |");

    const junit = formatScanJunit(report);
    expect(junit).toContain('<testsuite name="phiguard" tests="1" failures="1"');
    expect(junit).toContain(maskPhiValue("456-78-9012"));
    expect(junit).not.toContain("456-78-9012");
  });

  it("handles MCP JSON-RPC initialize, tools/list, and all 5 clinical tools cleanly", () => {
    const init = handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "initialize" });
    expect((init?.result as { serverInfo: { version: string } }).serverInfo.version).toBe(
      APP_VERSION,
    );

    const toolsList = handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const tools = (toolsList?.result as { tools: Array<{ name: string }> }).tools;
    expect(tools.map((t) => t.name)).toEqual([
      "phiguard_scan",
      "phiguard_deidentify",
      "phiguard_reidentify",
      "phiguard_validate_fhir",
      "phiguard_rules",
    ]);

    const deidCall = handleMcpRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: "Patient: Jane Doe\nSSN: 123-45-6789",
          profile: "hipaa",
          mode: "pseudonymize",
          secret: "mcp-key",
        },
      },
    });
    const textPayload = (deidCall?.result as { content: Array<{ text: string }> }).content[0]?.text;
    const parsed = JSON.parse(textPayload ?? "{}");
    expect(parsed.output).toContain("[PATIENT_01]");
    expect(parsed.output).toContain("[SSN_01]");

    const reidCall = handleMcpRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "phiguard_reidentify",
        arguments: {
          content: parsed.output,
          vault: parsed.vault,
          secret: "mcp-key",
        },
      },
    });
    const reidText = JSON.parse(
      (reidCall?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    );
    expect(reidText.output).toBe("Patient: Jane Doe\nSSN: 123-45-6789");
  });

  it("runs compiled dist/cli.cjs end-to-end (scan, clean, reidentify, validate, rules, SARIF, Markdown)", () => {
    const cliPath = path.resolve("dist/cli.cjs");
    expect(fs.existsSync(cliPath)).toBe(true);

    const versionOut = execFileSync(process.execPath, [cliPath, "--version"], {
      encoding: "utf-8",
    }).trim();
    expect(versionOut).toBe(APP_VERSION);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-cli-"));
    try {
      const bundlePath = path.join(tmpDir, "bundle.json");
      const safePath = path.join(tmpDir, "bundle.safe.json");
      const vaultPath = path.join(tmpDir, "vault.json");
      const mdPath = path.join(tmpDir, "report.md");

      fs.writeFileSync(bundlePath, getPreset("fhir-r4"), "utf-8");

      execFileSync(
        process.execPath,
        [cliPath, "scan", bundlePath, "--profile", "hipaa", "--markdown", "-o", mdPath],
        { encoding: "utf-8" },
      );
      expect(fs.readFileSync(mdPath, "utf-8")).toContain("## phiguard Clinical Compliance");

      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          bundlePath,
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "--secret",
          "cli-sec",
          "--vault-out",
          vaultPath,
          "-o",
          safePath,
        ],
        { encoding: "utf-8" },
      );

      const valOut = execFileSync(
        process.execPath,
        [cliPath, "validate", safePath, "--profile", "hipaa"],
        { encoding: "utf-8" },
      );
      expect(JSON.parse(valOut).hipaaCompliant).toBe(true);

      const badgeOut = execFileSync(
        process.execPath,
        [cliPath, "scan", safePath, "--profile", "hipaa", "--badge"],
        { encoding: "utf-8" },
      );
      expect(badgeOut).toContain("PHI_Safe-100%2F100_hipaa-10B981");

      const ndjsonDir = path.join(tmpDir, "bulk-ndjson");
      fs.mkdirSync(ndjsonDir, { recursive: true });
      const ndjsonPath = path.join(ndjsonDir, "Patient.ndjson");
      fs.writeFileSync(
        ndjsonPath,
        [
          JSON.stringify({
            resourceType: "Patient",
            id: "pat-cli-1",
            name: [{ family: "Tran", given: ["Minh"] }],
            birthDate: "1990-02-03",
          }),
          JSON.stringify({
            resourceType: "Encounter",
            id: "enc-cli-1",
            subject: { reference: "Patient/pat-cli-1" },
          }),
        ].join("\n"),
        "utf-8",
      );
      const dirScan = JSON.parse(
        execFileSync(
          process.execPath,
          [cliPath, "scan", ndjsonDir, "--profile", "hipaa", "--json"],
          {
            encoding: "utf-8",
          },
        ),
      ) as { filesScanned: number; files: Array<{ summary: { format: string } }> };
      expect(dirScan.filesScanned).toBe(1);
      expect(dirScan.files[0]?.summary.format).toBe("fhir-ndjson");

      const cleanDirIn = path.join(tmpDir, "notes-in");
      const cleanDirOut = path.join(tmpDir, "notes-safe");
      const cleanVault = path.join(tmpDir, "notes-vault.json");
      fs.mkdirSync(cleanDirIn, { recursive: true });
      fs.writeFileSync(path.join(cleanDirIn, "a.txt"), "Patient: Clara Oswald\nSSN: 123-45-6789\n");
      fs.writeFileSync(path.join(cleanDirIn, "b.txt"), "Follow-up for Patient: Clara Oswald.\n");

      const batchSummary = JSON.parse(
        execFileSync(
          process.execPath,
          [
            cliPath,
            "clean-dir",
            cleanDirIn,
            "-o",
            cleanDirOut,
            "--profile",
            "hipaa",
            "--secret",
            "batch-sec",
            "--vault-out",
            cleanVault,
            "--json",
          ],
          { encoding: "utf-8" },
        ),
      ) as { filesCleaned: number; totalFindings: number };
      expect(batchSummary.filesCleaned).toBe(2);
      expect(batchSummary.totalFindings).toBeGreaterThanOrEqual(3);
      expect(fs.readFileSync(path.join(cleanDirOut, "a.txt"), "utf-8")).toContain("[PATIENT_01]");
      expect(fs.readFileSync(path.join(cleanDirOut, "b.txt"), "utf-8")).toContain("[PATIENT_01]");
      expect(fs.existsSync(cleanVault)).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("installs git pre-commit, Claude PreToolUse & .mcp.json guards and blocks unredacted PHI tool calls", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-guard-"));
    try {
      fs.mkdirSync(path.join(tmpDir, ".git", "hooks"), { recursive: true });
      fs.writeFileSync(path.join(tmpDir, ".git", "hooks", "pre-commit"), "#!/bin/sh\necho ok\n");

      const dry = installGuards({ cwd: tmpDir, dryRun: true, profile: "hipaa" });
      expect(dry.dryRun).toBe(true);
      expect(dry.installedGitHook).toBe(true);
      expect(fs.existsSync(path.join(tmpDir, ".claude", "settings.json"))).toBe(false);

      const live = installGuards({ cwd: tmpDir, profile: "all" });
      expect(live.installedGitHook).toBe(true);
      expect(live.installedClaudeHook).toBe(true);
      expect(live.installedMcpConfig).toBe(true);

      const status = getGuardStatus(tmpDir);
      expect(status.gitHookInstalled).toBe(true);
      expect(status.claudeHookInstalled).toBe(true);
      expect(status.mcpConfigured).toBe(true);

      const hookText = fs.readFileSync(path.join(tmpDir, ".git", "hooks", "pre-commit"), "utf-8");
      expect(hookText).toContain("echo ok");
      expect(hookText).toContain("phiguard scan --staged");

      const blockedSsn = evaluatePreToolUsePayload(
        JSON.stringify({ tool_name: "Write", tool_input: { content: "Patient SSN: 123-45-6789" } }),
        "hipaa",
      );
      expect(blockedSsn.blocked).toBe(true);
      expect(blockedSsn.ruleIds).toContain("hipaa-ssn");

      const blockedBhyt = evaluatePreToolUsePayload(
        JSON.stringify({ tool_name: "Edit", tool_input: { new_string: "BHYT: DN4792612345678" } }),
        "vn-byt",
      );
      expect(blockedBhyt.blocked).toBe(true);

      const safeCall = evaluatePreToolUsePayload(
        JSON.stringify({ tool_name: "Write", tool_input: { content: "Patient: [PATIENT_01]" } }),
        "all",
      );
      expect(safeCall.blocked).toBe(false);

      expect(formatComplianceBadgeMarkdown(100, "vn-byt")).toContain("100%2F100_vn_byt-10B981");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies clinical CSV/TSV EHR cohorts while preserving numeric columns", () => {
    const csvInput = [
      "patient_id,patient_name,dob,admission_date,heart_rate,bmi,notes",
      'PAT-100,"Doe, Jane M.",1980-03-15,2026-04-01,78,22.4,"Follow-up for Jane Doe (SSN 123-45-6789)"',
      'PAT-100,"Doe, Jane M.",1980-03-15,2026-04-11,81,22.5,"Discharged in stable condition"',
      "PAT-200,Nguyen Van An,1930-01-10,2026-05-02,64,24.1,Normal ECG",
    ].join("\n");

    const audit = scan(csvInput, { profile: "hipaa" });
    expect(audit.summary.format).toBe("csv");
    expect(audit.findings.length).toBeGreaterThanOrEqual(7);

    const shifted = deidentify(csvInput, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "csv-cohort-key",
    });
    expect(shifted.format).toBe("csv");
    expect(shifted.output).not.toContain("Doe, Jane M.");
    expect(shifted.output).not.toContain("123-45-6789");
    expect(shifted.output).toContain(",78,22.4,");
    expect(shifted.output).toContain(",81,22.5,");
    expect(shifted.output).toContain(",1900,");

    const lines = shifted.output.trim().split("\n");
    expect(lines).toHaveLength(4);
    const colsRow1 = lines[1]?.split(",") ?? [];
    const colsRow2 = lines[2]?.split(",") ?? [];
    expect(colsRow1[0]).toBe(colsRow2[0]);
    const adm1 = new Date(colsRow1[3] ?? "").getTime();
    const adm2 = new Date(colsRow2[3] ?? "").getTime();
    expect(Math.round((adm2 - adm1) / 86_400_000)).toBe(10);

    const tsvInput = "mrn\tfull_name\tsys_bp\nMRN-901\tAlice Smith\t118\n";
    const tsvClean = deidentify(tsvInput, { profile: "hipaa", mode: "redact" });
    expect(tsvClean.format).toBe("csv");
    expect(tsvClean.output).toContain("\t[REDACTED_PATIENT]\t118\n");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-csv-"));
    try {
      const inFile = path.join(tmpDir, "cohort.csv");
      const outFile = path.join(tmpDir, "cohort.safe.csv");
      fs.writeFileSync(inFile, csvInput, "utf-8");
      execFileSync(
        process.execPath,
        [cliPath, "clean", inFile, "--format", "csv", "--profile", "hipaa", "-o", outFile],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("123-45-6789");
      expect(written).toContain(",78,22.4,");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies HL7 C-CDA R2 XML while preserving OIDs, LOINC codes, and clinical vitals", () => {
    const cdaXml = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<ClinicalDocument xmlns="urn:hl7-org:v3">',
      '  <templateId root="2.16.840.1.113883.10.20.22.1.1" extension="2015-08-01"/>',
      "  <recordTarget><patientRole>",
      '    <id root="2.16.840.1.113883.4.1" extension="123-45-6789"/>',
      '    <id root="2.16.840.1.113883.19.5" extension="MRN-44901"/>',
      "    <addr><streetAddressLine>450 Sutter St</streetAddressLine><city>Jackson</city><postalCode>83001</postalCode></addr>",
      '    <telecom value="tel:+1-415-555-0192"/>',
      "    <patient><name><given>Eleanor</given><family>Vance</family></name>",
      '      <birthTime value="19320814"/>',
      "    </patient>",
      "  </patientRole></recordTarget>",
      "  <componentOf><encompassingEncounter>",
      '    <effectiveTime><low value="20260301"/><high value="20260305"/></effectiveTime>',
      "  </encompassingEncounter></componentOf>",
      "  <component><structuredBody><component><section>",
      '    <code code="11502-2" codeSystem="2.16.840.1.113883.6.1"/>',
      "    <text>Patient Eleanor Vance (SSN 123-45-6789) HbA1c 6.8% stable</text>",
      '    <entry><observation><code code="4548-4" codeSystem="2.16.840.1.113883.6.1"/><value value="6.8" unit="%"/></observation></entry>',
      "  </section></component></structuredBody></component>",
      "</ClinicalDocument>",
    ].join("\n");

    expect(detectInputFormat(cdaXml)).toBe("cda");
    const audit = scan(cdaXml, { profile: "hipaa" });
    expect(audit.summary.format).toBe("cda");
    expect(audit.findings.length).toBeGreaterThanOrEqual(8);

    const shifted = deidentify(cdaXml, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "cda-unit-key",
    });
    expect(shifted.format).toBe("cda");
    expect(shifted.output).toContain(
      '<templateId root="2.16.840.1.113883.10.20.22.1.1" extension="2015-08-01"/>',
    );
    expect(shifted.output).toContain('code="11502-2"');
    expect(shifted.output).toContain('<value value="6.8" unit="%"/>');
    expect(shifted.output).toContain('<birthTime value="19000101"/>');
    expect(shifted.output).toContain("<postalCode>00000</postalCode>");
    expect(shifted.output).not.toContain("123-45-6789");
    expect(shifted.output).not.toContain("MRN-44901");
    expect(shifted.output).not.toContain("Eleanor");
    expect(shifted.output).not.toContain("Vance");
    expect(shifted.output).not.toContain("415-555-0192");

    // Preserve exact length-of-stay interval (March 1 -> March 5 = 4 days)
    const lowMatch = shifted.output.match(/<low value="(\d{8})"\/>/);
    const highMatch = shifted.output.match(/<high value="(\d{8})"\/>/);
    const lowVal = lowMatch?.[1] ?? "";
    const highVal = highMatch?.[1] ?? "";
    expect(lowVal).toHaveLength(8);
    expect(highVal).toHaveLength(8);
    const lowMs = Date.UTC(
      Number(lowVal.slice(0, 4)),
      Number(lowVal.slice(4, 6)) - 1,
      Number(lowVal.slice(6, 8)),
    );
    const highMs = Date.UTC(
      Number(highVal.slice(0, 4)),
      Number(highVal.slice(4, 6)) - 1,
      Number(highVal.slice(6, 8)),
    );
    expect(Math.round((highMs - lowMs) / 86_400_000)).toBe(4);

    expect(PLAYGROUND_PRESETS.some((p) => p.id === "hl7-cda")).toBe(true);
    expect(APP_VERSION).toBe("0.35.0");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-cda-"));
    try {
      const inFile = path.join(tmpDir, "summary.ccda");
      const outFile = path.join(tmpDir, "summary.safe.ccda");
      fs.writeFileSync(inFile, cdaXml, "utf-8");
      execFileSync(
        process.execPath,
        [cliPath, "clean", inFile, "--profile", "hipaa", "--mode", "redact", "-o", outFile],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("Eleanor");
      expect(written).toContain('<value value="6.8" unit="%"/>');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects & de-identifies ASC X12N 837P/835 EDI claims preserving envelopes & clinical/billing codes", () => {
    const x12Claim = [
      "ISA*00*          *00*          *ZZ*SUBMITTERID    *ZZ*PAYERID        *260301*0830*^*00501*000000905*0*P*:~",
      "GS*HC*SUBMITTERID*PAYERID*20260301*0830*1*X*005010X222A1~",
      "ST*837*0001*005010X222A1~",
      "BHT*0019*00*BATCH001*20260301*0830*CH~",
      "NM1*IL*1*VANCE*ELEANOR*M***MI*W123456789~",
      "N3*742 EVERGREEN TERRACE*APT 4B~",
      "N4*BOSTON*MA*03601~",
      "DMG*D8*19300412*F~",
      "REF*SY*123456789~",
      "PER*IC*ELEANOR VANCE*TE*6175550199*EM*eleanor@example.org~",
      "CLM*CLAIM9001*420.00***11:B:1*Y*A*Y*Y~",
      "DTP*435*D8*20260301~",
      "DTP*096*D8*20260305~",
      "DTP*472*RD8*20260301-20260305~",
      "HI*ABK:E119~",
      "SV1*HC:99214*210.00*UN*1***1~",
      "SE*15*0001~",
      "GE*1*1~",
      "IEA*1*000000905~",
    ].join("\n");

    const detected = scan(x12Claim, { profile: "hipaa" });
    expect(detected.format).toBe("x12");
    expect(detected.findings.length).toBeGreaterThanOrEqual(8);

    const shifted = deidentify(x12Claim, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "x12-unit-key",
    });
    expect(shifted.format).toBe("x12");
    expect(shifted.output).toContain("ST*837*0001*005010X222A1~");
    expect(shifted.output).toContain("CLM*CLAIM9001*420.00***11:B:1*Y*A*Y*Y~");
    expect(shifted.output).toContain("HI*ABK:E119~");
    expect(shifted.output).toContain("SV1*HC:99214*210.00*UN*1***1~");
    expect(shifted.output).toContain("SE*15*0001~");
    expect(shifted.output).toContain("DMG*D8*19000101*F~");
    expect(shifted.output).toContain("N4*[ADDR_");
    expect(shifted.output).toContain("*MA*00000~");
    expect(shifted.output).not.toContain("VANCE");
    expect(shifted.output).not.toContain("ELEANOR");
    expect(shifted.output).not.toContain("W123456789");
    expect(shifted.output).not.toContain("123456789");
    expect(shifted.output).not.toContain("6175550199");
    expect(shifted.output).not.toContain("eleanor@example.org");

    // Preserve exact 4-day clinical stay interval across Admission (435) and Discharge (096) & RD8
    const admMatch = shifted.output.match(/DTP\*435\*D8\*(\d{8})~/);
    const disMatch = shifted.output.match(/DTP\*096\*D8\*(\d{8})~/);
    const rd8Match = shifted.output.match(/DTP\*472\*RD8\*(\d{8})-(\d{8})~/);
    expect(admMatch?.[1]).toHaveLength(8);
    expect(disMatch?.[1]).toHaveLength(8);
    expect(rd8Match?.[1]).toBe(admMatch?.[1]);
    expect(rd8Match?.[2]).toBe(disMatch?.[1]);
    const admMs = Date.UTC(
      Number(admMatch?.[1]?.slice(0, 4)),
      Number(admMatch?.[1]?.slice(4, 6)) - 1,
      Number(admMatch?.[1]?.slice(6, 8)),
    );
    const disMs = Date.UTC(
      Number(disMatch?.[1]?.slice(0, 4)),
      Number(disMatch?.[1]?.slice(4, 6)) - 1,
      Number(disMatch?.[1]?.slice(6, 8)),
    );
    expect(Math.round((disMs - admMs) / 86_400_000)).toBe(4);

    // 3-digit Safe Harbor ZIP for standard prefix (94107 -> 94100) + strict redact
    const redacted = deidentify(x12Claim.replace("03601", "94107"), {
      profile: "hipaa",
      mode: "redact",
    });
    expect(redacted.output).toContain("*MA*[REDACTED_ZIP]~");
    expect(redacted.output).toContain("DMG*D8*[REDACTED_DOB]*F~");

    // Verify PLAYGROUND_PRESETS & re-scan hygiene on redacted output
    expect(PLAYGROUND_PRESETS.some((p) => p.id === "x12-837p")).toBe(true);
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    // CLI clean test on .x12 file
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-x12-"));
    try {
      const inFile = path.join(tmpDir, "claim.x12");
      const outFile = path.join(tmpDir, "claim.safe.x12");
      fs.writeFileSync(inFile, x12Claim, "utf-8");
      execFileSync(
        process.execPath,
        [cliPath, "clean", inFile, "--profile", "hipaa", "--mode", "redact", "-o", outFile],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("ELEANOR");
      expect(written).toContain("HI*ABK:E119~");
      expect(written).toContain("SE*15*0001~");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects & de-identifies NCPDP SCRIPT NewRx e-Prescribing XML preserving drug codes, intervals & idempotency", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "ncpdp-newrx");
    expect(preset).toBeDefined();
    const newRx = preset?.content ?? "";

    expect(detectInputFormat(newRx)).toBe("ncpdp");
    const initialScan = scan(newRx, { profile: "hipaa" });
    expect(initialScan.format).toBe("ncpdp");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(10);

    const shifted = deidentify(newRx, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "ncpdp-unit-key",
    });
    expect(shifted.format).toBe("ncpdp");
    expect(shifted.output).toContain(
      "<DrugDescription>Metformin HCl 500 MG Oral Tablet</DrugDescription>",
    );
    expect(shifted.output).toContain("<Code>00093104801</Code>");
    expect(shifted.output).toContain("<Quantity><Value>60</Value></Quantity>");
    expect(shifted.output).toContain("<DaysSupply>30</DaysSupply>");
    expect(shifted.output).toContain(
      "<Diagnosis><Primary><Code>E11.9</Code></Primary></Diagnosis>",
    );
    // Age > 89 capped to 1900 & 83001 ZIP generalized to 00000
    expect(shifted.output).toMatch(/<DateOfBirth><Date>1900(?:-01-01)?<\/Date><\/DateOfBirth>/);
    expect(shifted.output).toContain("<PostalCode>00000</PostalCode>");
    // Prescriber & patient identifiers and SigText free-text PHI removed
    expect(shifted.output).not.toContain("123-45-6789");
    expect(shifted.output).not.toContain("MRN-77410");
    expect(shifted.output).not.toContain("Eleanor");
    expect(shifted.output).not.toContain("Vance");
    expect(shifted.output).not.toContain("415-555-0192");
    expect(shifted.output).not.toContain("eleanor.vance@example.org");
    expect(shifted.output).not.toContain("AB1234563");
    expect(shifted.output).not.toContain("1234567893");
    expect(shifted.output).not.toContain("Brooks");

    // Preserve exact 4-day WrittenDate -> EffectiveDate interval
    const wMatch = shifted.output.match(
      /<WrittenDate><Date>(\d{4}-\d{2}-\d{2})<\/Date><\/WrittenDate>/,
    );
    const eMatch = shifted.output.match(
      /<EffectiveDate><Date>(\d{4}-\d{2}-\d{2})<\/Date><\/EffectiveDate>/,
    );
    expect(wMatch?.[1]).toBeDefined();
    expect(eMatch?.[1]).toBeDefined();
    const diffDays = Math.round(
      (Date.parse(`${eMatch?.[1]}T00:00:00Z`) - Date.parse(`${wMatch?.[1]}T00:00:00Z`)) /
        86_400_000,
    );
    expect(diffDays).toBe(4);

    // Strict redact mode + re-scan hygiene idempotency (score === 100)
    const redacted = deidentify(newRx, { profile: "hipaa", mode: "redact" });
    expect(redacted.output).toContain("<WrittenDate><Date>2026</Date></WrittenDate>");
    expect(redacted.output).toContain("<DateOfBirth><Date>1900-01-01</Date></DateOfBirth>");
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    // MCP & CLI E2E check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 90,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: { content: newRx, profile: "hipaa", mode: "redact", format: "ncpdp" },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("ncpdp");
    expect(mcpData.output).not.toContain("Eleanor");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-ncpdp-"));
    try {
      const inFile = path.join(tmpDir, "newrx.xml");
      const outFile = path.join(tmpDir, "newrx.safe.xml");
      fs.writeFileSync(inFile, newRx, "utf-8");
      execFileSync(
        process.execPath,
        [cliPath, "clean", inFile, "--profile", "hipaa", "--mode", "redact", "-o", outFile],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("123-45-6789");
      expect(written).toContain("<Code>00093104801</Code>");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects & de-identifies ASTM LIS2-A2 clinical lab messages preserving test IDs, R| results & intervals", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "astm-lis2");
    expect(preset).toBeDefined();
    const astmPayload = preset?.content ?? "";

    expect(detectInputFormat(astmPayload)).toBe("astm");
    const initialScan = scan(astmPayload, { profile: "hipaa" });
    expect(initialScan.format).toBe("astm");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(12);

    const shifted = deidentify(astmPayload, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "astm-unit-key",
    });
    expect(shifted.format).toBe("astm");
    expect(shifted.output).toContain("^^^4548-4^HbA1c^LN");
    expect(shifted.output).toContain("|6.8|%|4.0-5.6|H||F|");
    expect(shifted.output).toContain("Mindray^BS-480^1.0");
    expect(shifted.output).toContain("L|1|N");
    // Age > 89 DOB capped to 19000101 & 83001 ZIP -> 00000
    expect(shifted.output).toContain("|19000101|F|");
    expect(shifted.output).toContain("^00000||");
    // Direct identifiers & free-text comment PHI removed
    expect(shifted.output).not.toContain("Vance");
    expect(shifted.output).not.toContain("Eleanor");
    expect(shifted.output).not.toContain("123-45-6789");
    expect(shifted.output).not.toContain("MRN-88412");
    expect(shifted.output).not.toContain("415-555-0192");
    expect(shifted.output).toContain("fasted 12h before draw");

    // Preserve 4-day RequestedDate -> CollectionDate interval
    const oMatch = shifted.output.match(/O\|1\|[^|]*\|[^|]*\|[^|]*\|R\|(\d{8})\d*\|(\d{8})\d*\|/);
    expect(oMatch?.[1]).toBeDefined();
    expect(oMatch?.[2]).toBeDefined();
    const t0 = Date.UTC(
      Number(oMatch?.[1]?.slice(0, 4)),
      Number(oMatch?.[1]?.slice(4, 6)) - 1,
      Number(oMatch?.[1]?.slice(6, 8)),
    );
    const t1 = Date.UTC(
      Number(oMatch?.[2]?.slice(0, 4)),
      Number(oMatch?.[2]?.slice(4, 6)) - 1,
      Number(oMatch?.[2]?.slice(6, 8)),
    );
    expect(Math.round((t1 - t0) / 86_400_000)).toBe(4);

    // Strict redact & re-scan score === 100
    const redacted = deidentify(astmPayload.replace("83001", "94107"), {
      profile: "hipaa",
      mode: "redact",
    });
    expect(redacted.output).toContain("^[REDACTED_ZIP]||");
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    // MCP & CLI E2E check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 91,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: { content: astmPayload, profile: "hipaa", mode: "redact", format: "astm" },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("astm");
    expect(mcpData.output).toContain("|6.8|%|4.0-5.6|H||F|");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-astm-"));
    try {
      const inFile = path.join(tmpDir, "lab.astm");
      const outFile = path.join(tmpDir, "lab.safe.astm");
      fs.writeFileSync(inFile, astmPayload, "utf-8");
      execFileSync(
        process.execPath,
        [cliPath, "clean", inFile, "--profile", "hipaa", "--mode", "redact", "-o", outFile],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("123-45-6789");
      expect(written).toContain("^^^4548-4^HbA1c^LN");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects & de-identifies CDISC ODM-XML 1.3 trial exports preserving OIDs, quantitative endpoints & visit intervals", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "cdisc-odm");
    expect(preset).toBeDefined();
    const odmXml = preset?.content ?? "";

    expect(detectInputFormat(odmXml)).toBe("odm");
    const initialScan = scan(odmXml, { profile: "hipaa" });
    expect(initialScan.format).toBe("odm");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(10);

    const shifted = deidentify(odmXml, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "odm-unit-key",
    });
    expect(shifted.format).toBe("odm");
    expect(shifted.output).toContain('StudyOID="STUDY-ONC-2026"');
    expect(shifted.output).toContain('<ItemData ItemOID="VS.SYSBP" Value="128"/>');
    expect(shifted.output).toContain('<ItemData ItemOID="LB.HBA1C" Value="6.8"/>');
    expect(shifted.output).toContain('<ItemData ItemOID="DM.BRTHDTC" Value="1900"/>');
    expect(shifted.output).toContain('<ItemData ItemOID="DM.ZIP" Value="00000"/>');
    expect(shifted.output).not.toContain("PAT-88412");
    expect(shifted.output).not.toContain("Vance");
    expect(shifted.output).not.toContain("Eleanor");
    expect(shifted.output).not.toContain("123-45-6789");
    expect(shifted.output).not.toContain("415-555-0192");
    expect(shifted.output).not.toContain("eleanor.vance@example.org");
    expect(shifted.output).toContain("mild headache on day 4");

    // Verify exact 4-day DM.RFSTDTC -> AE.AESTDTC interval preserved
    const rfMatch = shifted.output.match(/ItemOID="DM\.RFSTDTC"\s+Value="(\d{4}-\d{2}-\d{2})"/);
    const aeMatch = shifted.output.match(/ItemOID="AE\.AESTDTC"\s+Value="(\d{4}-\d{2}-\d{2})"/);
    expect(rfMatch?.[1]).toBeDefined();
    expect(aeMatch?.[1]).toBeDefined();
    const diffDays = Math.round(
      (Date.parse(`${aeMatch?.[1]}T00:00:00Z`) - Date.parse(`${rfMatch?.[1]}T00:00:00Z`)) /
        86_400_000,
    );
    expect(diffDays).toBe(4);

    // Strict redact & re-scan hygiene (score === 100)
    const redacted = deidentify(odmXml.replace("83001", "94107"), {
      profile: "hipaa",
      mode: "redact",
    });
    expect(redacted.output).toContain('<ItemData ItemOID="DM.ZIP" Value="94100"/>');
    expect(redacted.output).toContain('<ItemData ItemOID="DM.BRTHDTC" Value="1900-01-01"/>');
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    // MCP & CLI .odm file E2E
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 92,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: { content: odmXml, profile: "hipaa", mode: "redact", format: "odm" },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("odm");
    expect(mcpData.output).toContain('<ItemData ItemOID="VS.SYSBP" Value="128"/>');

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-odm-"));
    try {
      const inFile = path.join(tmpDir, "trial.odm");
      const outFile = path.join(tmpDir, "trial.safe.odm");
      fs.writeFileSync(inFile, odmXml, "utf-8");
      execFileSync(
        process.execPath,
        [cliPath, "clean", inFile, "--profile", "hipaa", "--mode", "redact", "-o", outFile],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("123-45-6789");
      expect(written).toContain('<ItemData ItemOID="LB.HBA1C" Value="6.8"/>');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects & de-identifies OHDSI OMOP CDM v5.4 tables & JSONL preserving concept IDs, measurements & visit intervals", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "omop-cdm");
    expect(preset).toBeDefined();
    const omopJson = preset?.content ?? "";

    expect(detectInputFormat(omopJson)).toBe("omop");
    const initialScan = scan(omopJson, { profile: "hipaa" });
    expect(initialScan.format).toBe("omop");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(10);

    const shifted = deidentify(omopJson, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "omop-unit-key",
    });
    expect(shifted.format).toBe("omop");

    const parsedShifted = JSON.parse(shifted.output) as {
      person: Array<{
        person_id: number;
        gender_concept_id: number;
        year_of_birth: number;
        month_of_birth: number | null;
        day_of_birth: number | null;
        birth_datetime: string;
        person_source_value: string;
      }>;
      location: Array<{ zip: string; address_1: string }>;
      visit_occurrence: Array<{
        visit_concept_id: number;
        visit_start_date: string;
        visit_end_date: string;
      }>;
      measurement: Array<{
        measurement_concept_id: number;
        value_as_number: number;
        measurement_date: string;
      }>;
      note: Array<{ note_title: string; note_text: string }>;
    };

    expect(parsedShifted.person[0]?.person_id).toBe(9001);
    expect(parsedShifted.person[0]?.gender_concept_id).toBe(8532);
    expect(parsedShifted.person[0]?.year_of_birth).toBe(1900);
    expect(parsedShifted.person[0]?.month_of_birth).toBeNull();
    expect(parsedShifted.person[0]?.day_of_birth).toBeNull();
    expect(parsedShifted.person[0]?.birth_datetime).toBe("1900-01-01");
    expect(parsedShifted.person[0]?.person_source_value).not.toBe("MRN-88412");
    expect(parsedShifted.location[0]?.zip).toBe("00000");
    expect(parsedShifted.visit_occurrence[0]?.visit_concept_id).toBe(9201);
    expect(parsedShifted.measurement[0]?.measurement_concept_id).toBe(3004410);
    expect(parsedShifted.measurement[0]?.value_as_number).toBe(6.8);
    expect(parsedShifted.note[0]?.note_text).toContain("HbA1c 6.8%");
    expect(parsedShifted.note[0]?.note_text).not.toContain("123-45-6789");
    expect(parsedShifted.note[0]?.note_text).not.toContain("415-555-0192");

    // Preserve exact 4-day visit_start_date -> visit_end_date interval
    const vStart = parsedShifted.visit_occurrence[0]?.visit_start_date ?? "";
    const vEnd = parsedShifted.visit_occurrence[0]?.visit_end_date ?? "";
    expect(vStart).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(vEnd).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(parsedShifted.measurement[0]?.measurement_date).toBe(vEnd);
    const diffDays = Math.round(
      (Date.parse(`${vEnd}T00:00:00Z`) - Date.parse(`${vStart}T00:00:00Z`)) / 86_400_000,
    );
    expect(diffDays).toBe(4);

    // Multi-line OMOP JSONL detection & strict redact idempotency (score === 100)
    const omopJsonl = [
      JSON.stringify({ person_id: 11, year_of_birth: 1982, person_source_value: "MRN-11" }),
      JSON.stringify({
        person_id: 11,
        note_date: "2026-04-10",
        note_text: "Call 415-555-0199 for labs",
      }),
    ].join("\n");
    expect(detectInputFormat(omopJsonl)).toBe("omop");
    const redactedJsonl = deidentify(omopJsonl, { profile: "hipaa", mode: "redact" });
    expect(scan(redactedJsonl.output, { profile: "hipaa" }).summary.score).toBe(100);

    const redactedFull = deidentify(omopJson.replace("83001", "94107"), {
      profile: "hipaa",
      mode: "redact",
    });
    expect(scan(redactedFull.output, { profile: "hipaa" }).summary.score).toBe(100);

    // MCP & CLI .omop E2E check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 93,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: { content: omopJson, profile: "hipaa", mode: "redact", format: "omop" },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("omop");
    expect(mcpData.output).toContain('"value_as_number": 6.8');

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-omop-"));
    try {
      const inFile = path.join(tmpDir, "cohort.omop");
      const outFile = path.join(tmpDir, "cohort.safe.omop");
      fs.writeFileSync(inFile, omopJson, "utf-8");
      execFileSync(
        process.execPath,
        [cliPath, "clean", inFile, "--profile", "hipaa", "--mode", "redact", "-o", outFile],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("123-45-6789");
      expect(written).toContain('"measurement_concept_id": 3004410');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies openEHR Canonical JSON compositions preserving archetypes, DV_QUANTITY & temporal intervals (v0.12.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "openehr-composition");
    expect(preset).toBeDefined();
    const openEhrJson = preset?.content ?? "";

    expect(detectInputFormat(openEhrJson)).toBe("openehr");
    const initialScan = scan(openEhrJson, { profile: "hipaa" });
    expect(initialScan.format).toBe("openehr");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(7);

    const shifted = deidentify(openEhrJson, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "openehr-unit-key",
    });
    expect(shifted.format).toBe("openehr");
    expect(shifted.output).not.toContain("Dr. Nguyen Hoang");
    expect(shifted.output).not.toContain("NPI-1234567893");
    expect(shifted.output).not.toContain("Eleanor Vance");
    expect(shifted.output).not.toContain("123-45-6789");
    expect(shifted.output).not.toContain("742 Evergreen Terrace");
    expect(shifted.output).not.toContain("94107");
    expect(shifted.output).toContain("94100");
    expect(shifted.output).toContain("1900-01-01");
    expect(shifted.output).toContain("openEHR-EHR-COMPOSITION.encounter.v1");
    expect(shifted.output).toContain('"magnitude": 128');

    const shiftedParsed = JSON.parse(shifted.output) as {
      context: { start_time: { value: string }; end_time: { value: string } };
    };
    const startMs = Date.parse(shiftedParsed.context.start_time.value);
    const endMs = Date.parse(shiftedParsed.context.end_time.value);
    expect(endMs - startMs).toBe(45 * 60_000);

    const redacted = deidentify(openEhrJson, {
      profile: "hipaa",
      mode: "redact",
    });
    expect(redacted.output).toContain("1900-01-01");
    expect(redacted.output).toContain("[REDACTED_ZIP]");
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    // MCP & CLI --format openehr E2E check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 94,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: openEhrJson,
          profile: "hipaa",
          mode: "redact",
          format: "openehr",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("openehr");
    expect(mcpData.output).toContain('"magnitude": 128');

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-openehr-"));
    try {
      const inFile = path.join(tmpDir, "composition.openehr");
      const outFile = path.join(tmpDir, "composition.safe.openehr");
      fs.writeFileSync(inFile, openEhrJson, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "openehr",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("123-45-6789");
      expect(written).toContain("openEHR-EHR-COMPOSITION.encounter.v1");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies ICH E2B(R2/R3) ICSR XML & JSON preserving MedDRA codes, drugs & onset intervals (v0.13.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "e2b-icsr");
    expect(preset).toBeDefined();
    const e2bXml = preset?.content ?? "";

    expect(detectInputFormat(e2bXml)).toBe("e2b");
    const initialScan = scan(e2bXml, { profile: "hipaa" });
    expect(initialScan.format).toBe("e2b");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(10);

    const shifted = deidentify(e2bXml, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "e2b-unit-key",
    });
    expect(shifted.format).toBe("e2b");
    expect(shifted.output).not.toContain("Dr. Hannah");
    expect(shifted.output).not.toContain("MRN-992184");
    expect(shifted.output).not.toContain("Eleanor Vance");
    expect(shifted.output).not.toContain("123-45-6789");
    expect(shifted.output).not.toContain("742 Evergreen Terrace");
    expect(shifted.output).not.toContain("94107");
    expect(shifted.output).toContain("94100");
    expect(shifted.output).toContain("<patientbirthdate>19000101</patientbirthdate>");
    expect(shifted.output).toContain("<patientonsetage>90+</patientonsetage>");
    expect(shifted.output).toContain("<reactionmeddrapt>10002272</reactionmeddrapt>");
    expect(shifted.output).toContain("<medicinalproduct>CEFTAZIDIME</medicinalproduct>");

    const rxMatch = shifted.output.match(/<reactionstartdate>(\d{8})<\/reactionstartdate>/);
    const rcMatch = shifted.output.match(/<receiptdate>(\d{8})<\/receiptdate>/);
    expect(rxMatch?.[1]).toBeTruthy();
    expect(rcMatch?.[1]).toBeTruthy();
    const rxMs = Date.UTC(
      Number(rxMatch?.[1]?.slice(0, 4)),
      Number(rxMatch?.[1]?.slice(4, 6)) - 1,
      Number(rxMatch?.[1]?.slice(6, 8)),
    );
    const rcMs = Date.UTC(
      Number(rcMatch?.[1]?.slice(0, 4)),
      Number(rcMatch?.[1]?.slice(4, 6)) - 1,
      Number(rcMatch?.[1]?.slice(6, 8)),
    );
    expect(Math.round((rcMs - rxMs) / 86_400_000)).toBe(3);

    const redacted = deidentify(e2bXml, {
      profile: "hipaa",
      mode: "redact",
    });
    expect(redacted.output).toContain("<patientbirthdate>19000101</patientbirthdate>");
    expect(redacted.output).toContain("<patientonsetage>90+</patientonsetage>");
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    const e2bJson = JSON.stringify({
      ichicsr: {
        safetyreport: {
          safetyreportid: "US-BETA-2026-441",
          receiptdate: "2026-05-10",
          patient: {
            patientinitial: "J.D.",
            patientbirthdate: "1985-02-14",
            reaction: [{ reactionmeddrapt: "10042434", reactionstartdate: "2026-05-08" }],
          },
        },
      },
    });
    expect(detectInputFormat(e2bJson)).toBe("e2b");
    const jsonCleaned = deidentify(e2bJson, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "e2b-json-key",
    });
    expect(jsonCleaned.format).toBe("e2b");
    expect(jsonCleaned.output).not.toContain("J.D.");
    expect(jsonCleaned.output).toContain('"reactionmeddrapt": "10042434"');

    // MCP & CLI --format e2b E2E check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 95,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: e2bXml,
          profile: "hipaa",
          mode: "redact",
          format: "e2b",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("e2b");
    expect(mcpData.output).toContain("<medicinalproduct>CEFTAZIDIME</medicinalproduct>");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-e2b-"));
    try {
      const inFile = path.join(tmpDir, "case.e2b");
      const outFile = path.join(tmpDir, "case.safe.e2b");
      fs.writeFileSync(inFile, e2bXml, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "e2b",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("123-45-6789");
      expect(written).toContain("<reactionmeddrapt>10002272</reactionmeddrapt>");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies GA4GH Phenopackets v2 (ISO 4454) preserving ontologies, VCF alleles & onset intervals (v0.14.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "phenopacket-v2");
    expect(preset).toBeDefined();
    const packetJson = preset?.content ?? "";

    expect(detectInputFormat(packetJson)).toBe("phenopacket");
    const initialScan = scan(packetJson, { profile: "hipaa" });
    expect(initialScan.format).toBe("phenopacket");
    expect(initialScan.findings.length).toBeGreaterThanOrEqual(8);

    const shifted = deidentify(packetJson, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "phenopacket-unit-key",
    });
    expect(shifted.format).toBe("phenopacket");
    const shiftedObj = JSON.parse(shifted.output) as {
      id: string;
      subject: {
        id: string;
        alternateIds: string[];
        dateOfBirth: string;
        timeAtLastEncounter: { age: { iso8601duration: string }; timestamp: string };
        sex: string;
        karyotypicSex: string;
      };
      phenotypicFeatures: Array<{ type: { id: string; label: string }; description: string }>;
      biosamples: Array<{ timeOfCollection: { timestamp: string }; description: string }>;
      interpretations: Array<{
        diagnosis: {
          disease: { id: string };
          genomicInterpretations: Array<{
            variantInterpretation: {
              variationDescriptor: {
                geneContext: { symbol: string };
                vcfRecord: { pos: number; ref: string; alt: string };
              };
            };
          }>;
        };
      }>;
      files: Array<{ uri: string }>;
      metaData: {
        created: string;
        createdBy: string;
        submittedBy: string;
        phenopacketSchemaVersion: string;
      };
    };

    expect(shiftedObj.subject.id).not.toContain("PT-884210");
    expect(shiftedObj.subject.alternateIds[0]).not.toContain("MRN-992184");
    expect(shiftedObj.subject.dateOfBirth).toBe("1900-01-01");
    expect(shiftedObj.subject.timeAtLastEncounter.age.iso8601duration).toBe("P90Y");
    expect(shiftedObj.subject.sex).toBe("FEMALE");
    expect(shiftedObj.subject.karyotypicSex).toBe("XX");
    expect(shiftedObj.phenotypicFeatures[0]?.type.id).toBe("HP:0001250");
    expect(shiftedObj.phenotypicFeatures[0]?.description).not.toContain("Eleanor Vance");
    expect(shiftedObj.biosamples[0]?.description).not.toContain("123-45-6789");
    expect(shiftedObj.interpretations[0]?.diagnosis.disease.id).toBe("MONDO:0005015");
    expect(
      shiftedObj.interpretations[0]?.diagnosis.genomicInterpretations[0]?.variantInterpretation
        .variationDescriptor.geneContext.symbol,
    ).toBe("SCN1A");
    expect(
      shiftedObj.interpretations[0]?.diagnosis.genomicInterpretations[0]?.variantInterpretation
        .variationDescriptor.vcfRecord.pos,
    ).toBe(166041234);
    expect(shiftedObj.files[0]?.uri).toMatch(/\.vcf\.gz$/);
    expect(shiftedObj.files[0]?.uri).not.toContain("Eleanor_Vance");
    expect(shiftedObj.metaData.createdBy).not.toContain("Hannah Lin");
    expect(shiftedObj.metaData.submittedBy).not.toContain("UCSF Medical Center");
    expect(shiftedObj.metaData.phenopacketSchemaVersion).toBe("2.0");

    // Preserve 2-day interval between biosample collection and last encounter
    const colMs = Date.parse(shiftedObj.biosamples[0]?.timeOfCollection.timestamp ?? "");
    const encMs = Date.parse(shiftedObj.subject.timeAtLastEncounter.timestamp);
    expect(Math.round((encMs - colMs) / 86_400_000)).toBe(2);

    // Strict Safe Harbor redaction achieves score 100 on re-scan
    const redacted = deidentify(packetJson, { profile: "hipaa", mode: "redact" });
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    // Family wrapper support
    const familyPayload = JSON.stringify({
      id: "FAM-2026-07",
      proband: JSON.parse(packetJson),
      pedigree: {
        persons: [
          { familyId: "FAM-2026-07", individualId: "PT-884210", paternalId: "0", maternalId: "0" },
        ],
      },
      metaData: {
        createdBy: "Dr. Tran",
        submittedBy: "Genomics Core",
        phenopacketSchemaVersion: "2.0",
      },
    });
    expect(detectInputFormat(familyPayload)).toBe("phenopacket");
    const famClean = deidentify(familyPayload, { profile: "hipaa", mode: "redact" });
    expect(famClean.output).not.toContain("FAM-2026-07");
    expect(famClean.output).not.toContain("Dr. Tran");

    // MCP & CLI --format phenopacket E2E check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 96,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: packetJson,
          profile: "hipaa",
          mode: "redact",
          format: "phenopacket",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("phenopacket");
    expect(mcpData.output).toContain("HP:0001250");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-phenopacket-"));
    try {
      const inFile = path.join(tmpDir, "case.phenopacket");
      const outFile = path.join(tmpDir, "case.safe.phenopacket");
      fs.writeFileSync(inFile, packetJson, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "phenopacket",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("123-45-6789");
      expect(written).toContain("MONDO:0005015");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies CDISC Dataset-JSON v1.1 & v1.0 preserving SDTM metadata, MedDRA terms & subject intervals (v0.15.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "cdisc-dataset-json");
    expect(preset).toBeDefined();
    const datasetText = preset?.content ?? "";

    expect(detectInputFormat(datasetText)).toBe("dataset-json");
    const initialScan = scan(datasetText, { profile: "hipaa" });
    expect(initialScan.format).toBe("dataset-json");
    expect(initialScan.findings.some((f) => f.ruleId === "dataset-json-subject-id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "dataset-json-age-over-89")).toBe(true);

    const shifted = deidentify(datasetText, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "dataset-json-unit-key",
    });
    expect(shifted.format).toBe("dataset-json");
    expect(shifted.output).not.toContain("SUBJ-2026-0419");
    expect(shifted.output).not.toContain("Dr. Nguyen Van Minh");
    expect(shifted.output).not.toContain("minhnv@hospital.example.org");
    expect(shifted.output).not.toContain("123-45-6789");
    expect(shifted.output).not.toContain("Metro Clinical Research Center");

    const shiftedObj = JSON.parse(shifted.output) as {
      datasetJSONVersion: string;
      studyOID: string;
      rows: unknown[][];
    };
    expect(shiftedObj.datasetJSONVersion).toBe("1.1.0");
    expect(shiftedObj.studyOID).toBe("STD.ONCO-2026-01");
    expect(shiftedObj.rows[0]?.[2]).toBe(shiftedObj.rows[1]?.[2]); // Deterministic USUBJID token
    expect(shiftedObj.rows[0]?.[5]).toBe("1900-01-01"); // BRTHDTC age > 89 cap
    expect(shiftedObj.rows[0]?.[6]).toBe(90); // AGE numeric cap > 89
    expect(shiftedObj.rows[0]?.[8]).toBe("Headache"); // AEDECOD MedDRA preserved
    expect(shiftedObj.rows[0]?.[9]).toBe("MILD"); // AESEV preserved

    // Verify exact AE onset -> end interval preservation across rows (4 days in row 0, 2 days in row 1)
    const aeStart0 = Date.parse(String(shiftedObj.rows[0]?.[10]));
    const aeEnd0 = Date.parse(String(shiftedObj.rows[0]?.[11]));
    const aeStart1 = Date.parse(String(shiftedObj.rows[1]?.[10]));
    const aeEnd1 = Date.parse(String(shiftedObj.rows[1]?.[11]));
    expect(Math.round((aeEnd0 - aeStart0) / 86_400_000)).toBe(4);
    expect(Math.round((aeEnd1 - aeStart1) / 86_400_000)).toBe(2);

    // Dataset-JSON v1.0 nested clinicalData structure
    const v1Payload = JSON.stringify({
      clinicalData: {
        studyOID: "STD.CARDIO-2026",
        itemGroupData: {
          "IG.DM": {
            records: 1,
            name: "DM",
            items: [
              { OID: "IT.USUBJID", name: "USUBJID", dataType: "string" },
              { OID: "IT.DMDTC", name: "DMDTC", dataType: "date" },
            ],
            itemData: [["SUBJ-CARD-77", "2026-02-10"]],
          },
        },
      },
    });
    expect(detectInputFormat(v1Payload)).toBe("dataset-json");
    const v1Clean = deidentify(v1Payload, { profile: "hipaa", mode: "redact" });
    expect(v1Clean.output).not.toContain("SUBJ-CARD-77");
    expect(v1Clean.output).toContain("STD.CARDIO-2026");

    // MCP & CLI --format dataset-json E2E check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 97,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: datasetText,
          profile: "hipaa",
          mode: "redact",
          format: "dataset-json",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("dataset-json");
    expect(mcpData.output).toContain("Headache");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-djson-"));
    try {
      const inFile = path.join(tmpDir, "ae.djson");
      const outFile = path.join(tmpDir, "ae.safe.djson");
      fs.writeFileSync(inFile, datasetText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "dataset-json",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const written = fs.readFileSync(outFile, "utf-8");
      expect(written).not.toContain("123-45-6789");
      expect(written).toContain("Headache");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("scrubs HL7 v2 MRG, EVN, GT1, IN1/IN2, ORC, SPM, Z-segments, ~ repetitions, apt/county, and cross-field PHI while keeping numeric labs & nulls intact (v0.16.0)", () => {
    const hl7Repro = [
      "MSH|^~\\&|LAB|FAC|RCV|RFAC|20260101120000||ADT^A40|1|P|2.5",
      "EVN|A40|20260101120000",
      'PID|1||12345^^^HOSP^MR||DOE^JOHN^Q^JR^DR|""|19800515|M|||123 MAIN ST^APT 4^SPRINGFIELD^IL^62701^^H^^SANGAMON~9 OAK AVE^^PEORIA^IL^61602|||||||||D1234567',
      "MRG|99999^^^HOSP^MR||ACCT777||||DOE^JOHNNY",
      "NK1|1|DOE^MARY|MTH||555-234-5678|555-234-9999|||||||||||||||||||||||||||SK1112233||||444556666",
      "GT1|1|G1|DOE^JANE||1 ELM ST^^SPRINGFIELD^IL^62701|||19820101|||||||||||987654321",
      "IN1|1|PLAN01||Aetna||||||||||||DOE^JOHN||19800515|123 MAIN ST^APT 4^SPRINGFIELD^IL^62701|||||||||||||||||POL5566|||||||||||||INS9988",
      "IN2|1|111223333",
      "ORC|NW|ORD111|FIL222|GRP333|||||20260102",
      "OBX|1|NM|GLUCOSE||123|mg/dL||H|||F|||20260101",
      "OBX|2|TX|NOTE^Note||Spoke with JOHN DOE, prior MRN 99999, SSN 111-22-3333||||||F|||20260101",
      "SPM|1|SPEC01|||||||||||||||20260103^20260104|20260104",
      'ZPI|Custom Z note referencing 99999 and DOE^JOHN|""',
    ].join("\n");

    const pseudoRes = deidentify(hl7Repro, {
      profile: "hipaa",
      mode: "pseudonymize",
      secret: "repro-secret",
    });

    for (const leaked of [
      "99999",
      "ACCT777",
      "JOHNNY",
      "D1234567",
      "PEORIA",
      "61602",
      "SANGAMON",
      "APT 4",
      "987654321",
      "111223333",
      "111-22-3333",
      "444556666",
      "20260101",
      "20260102",
      "20260103",
      "20260104",
      "JOHN DOE",
      "INS9988",
    ]) {
      expect(pseudoRes.output).not.toContain(leaked);
    }

    // Generalized ZIPs and Safe Harbor year-only dates are retained while structure stays aligned.
    expect(pseudoRes.output).toContain("62700");
    expect(pseudoRes.output).toContain("61600");
    expect(pseudoRes.output).toContain('PID|1||[MRN_01]||[PATIENT_01]|""|');
    // Quantitative glucose reading 123 must NOT be rewritten by house number "123 MAIN ST"
    expect(pseudoRes.output).toContain("OBX|1|NM|GLUCOSE||123|mg/dL||H|||F|||2026");
    // Explicit null "" in ZPI field 2 stays untouched
    expect(pseudoRes.output.endsWith('|""')).toBe(true);
    // MRG-1 token matches propagated MRN token in OBX-5 and ZPI-1
    const mrgLine = pseudoRes.output.split("\n").find((l) => l.startsWith("MRG|")) ?? "";
    const mrgToken = mrgLine.split("|")[1] ?? "";
    expect(mrgToken).toMatch(/^\[MRN_\d+\]$/);
    const zpiLine = pseudoRes.output.split("\n").find((l) => l.startsWith("ZPI|")) ?? "";
    expect(zpiLine).toContain(mrgToken);

    // Date-shift mode shifts EVN-2, ORC-9, GT1-8, OBX-14, SPM-17 consistently per subject
    const shiftRes = deidentify(hl7Repro, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "repro-secret",
    });
    expect(shiftRes.output).not.toContain("20260101");
    expect(shiftRes.output).not.toContain("987654321");
    expect(shiftRes.output).not.toContain("111223333");
    const evnShifted =
      shiftRes.output
        .split("\n")
        .find((l) => l.startsWith("EVN|"))
        ?.split("|")[2] ?? "";
    const obxShifted =
      shiftRes.output
        .split("\n")
        .find((l) => l.startsWith("OBX|1|"))
        ?.split("|")[14] ?? "";
    expect(evnShifted.slice(0, 8)).toBe(obxShifted.slice(0, 8));
  });

  it("auto-detects and de-identifies REDCap flat and EAV clinical research JSON exports preserving events & intervals (v0.17.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "redcap");
    expect(preset).toBeDefined();
    const redcapText = preset?.content ?? "";

    expect(detectInputFormat(redcapText)).toBe("redcap");
    const initialScan = scan(redcapText, { profile: "hipaa" });
    expect(initialScan.format).toBe("redcap");
    expect(initialScan.findings.some((f) => f.ruleId === "redcap-record-id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "redcap-age-over-89")).toBe(true);

    const shifted = deidentify(redcapText, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "redcap-unit-key",
    });
    expect(shifted.format).toBe("redcap");
    expect(shifted.output).not.toContain("REDCAP-SUBJ-402");
    expect(shifted.output).not.toContain("Evelyn");
    expect(shifted.output).not.toContain("Harper");
    expect(shifted.output).not.toContain("MRN-774920");
    expect(shifted.output).not.toContain("evelyn.harper@example.org");
    expect(shifted.output).not.toContain("810 Pine Street");

    const rows = JSON.parse(shifted.output) as Array<{
      record_id: string;
      redcap_event_name: string;
      dob?: string;
      age_years?: number;
      consent_date?: string;
      visit_date?: string;
      systolic_bp?: number;
      hba1c_pct?: number;
      demographics_complete?: string;
      lab_followup_complete?: string;
    }>;
    expect(rows).toHaveLength(2);
    expect(rows[0]?.record_id).toBe(rows[1]?.record_id); // Consistent per-subject record token
    expect(rows[0]?.redcap_event_name).toBe("baseline_arm_1");
    expect(rows[1]?.redcap_event_name).toBe("week4_arm_1");
    expect(rows[0]?.dob).toBe("1900-01-01");
    expect(rows[0]?.age_years).toBe(90);
    expect(rows[0]?.systolic_bp).toBe(138);
    expect(rows[1]?.hba1c_pct).toBe(6.1);
    expect(rows[0]?.demographics_complete).toBe("2");
    expect(rows[1]?.lab_followup_complete).toBe("2");

    // Verify exact 28-day consent -> week4 visit interval preserved
    const consentMs = Date.parse(rows[0]?.consent_date ?? "");
    const visitMs = Date.parse(rows[1]?.visit_date ?? "");
    expect(Math.round((visitMs - consentMs) / 86_400_000)).toBe(28);

    // EAV (long) REDCap format support
    const eavPayload = JSON.stringify([
      {
        record: "SUBJ-EAV-99",
        field_name: "first_name",
        value: "Marcus",
        redcap_event_name: "arm_1",
      },
      {
        record: "SUBJ-EAV-99",
        field_name: "visit_date",
        value: "2026-05-10",
        redcap_event_name: "arm_1",
      },
      {
        record: "SUBJ-EAV-99",
        field_name: "glucose_mgdl",
        value: "105",
        redcap_event_name: "arm_1",
      },
    ]);
    expect(detectInputFormat(eavPayload)).toBe("redcap");
    const eavClean = deidentify(eavPayload, { profile: "hipaa", mode: "redact" });
    expect(eavClean.output).not.toContain("SUBJ-EAV-99");
    expect(eavClean.output).not.toContain("Marcus");
    expect(eavClean.output).toContain("glucose_mgdl");
    expect(eavClean.output).toContain('"105"');

    // MCP tool check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 117,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: redcapText,
          profile: "hipaa",
          mode: "redact",
          format: "redcap",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("redcap");
    expect(mcpData.output).toContain("baseline_arm_1");

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-redcap-"));
    try {
      const inFile = path.join(tmpDir, "redcap.json");
      const outFile = path.join(tmpDir, "redcap.safe.json");
      fs.writeFileSync(inFile, redcapText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "redcap",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("REDCAP-SUBJ-402");
      expect(cliOut).toContain("week4_arm_1");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies GA4GH VCF v4.x clinical headers preserving variants & genotypes (v0.18.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "vcf");
    expect(preset).toBeDefined();
    const vcfText = preset?.content ?? "";

    expect(detectInputFormat(vcfText)).toBe("vcf");
    const initialScan = scan(vcfText, { profile: "hipaa" });
    expect(initialScan.format).toBe("vcf");
    expect(initialScan.findings.some((f) => f.ruleId === "vcf-file-date")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "vcf-sample-id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "vcf-patient-name")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "vcf-age-over-89")).toBe(true);

    const shifted = deidentify(vcfText, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "vcf-unit-key",
    });
    expect(shifted.format).toBe("vcf");
    expect(shifted.output).toContain("##fileformat=VCFv4.2");
    expect(shifted.output).toContain(
      "chr17\t43094464\trs80357906\tC\tT\t99\tPASS\tDP=118\tGT:DP\t0/1:118\t0/0:95",
    );
    expect(shifted.output).not.toContain("VCF-SUBJ-804");
    expect(shifted.output).not.toContain("PAT-801");
    expect(shifted.output).not.toContain("Elena Rostova");
    expect(shifted.output).not.toContain("MRN-884210");
    expect(shifted.output).not.toContain("20260412");
    expect(shifted.output).toContain("DOB=1900-01-01");
    expect(shifted.output).toContain("Age=90+");

    // Consistent pseudonym across ##SAMPLE, ##PEDIGREE, and #CHROM column headers
    const sampleMatch = shifted.output.match(/##SAMPLE=<ID=([^,]+)/);
    const chromLine = shifted.output.split("\n").find((l) => l.startsWith("#CHROM\t")) ?? "";
    const cols = chromLine.split("\t");
    expect(sampleMatch?.[1]).toBeDefined();
    expect(cols[9]).toBe(sampleMatch?.[1]);

    // MCP check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 118,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: vcfText,
          profile: "hipaa",
          mode: "redact",
          format: "vcf",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("vcf");
    expect(mcpData.output).toContain("rs80357906");

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-vcf-"));
    try {
      const inFile = path.join(tmpDir, "cohort.vcf");
      const outFile = path.join(tmpDir, "cohort.safe.vcf");
      fs.writeFileSync(inFile, vcfText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "vcf",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("Elena Rostova");
      expect(cliOut).toContain("chr17\t43094464\trs80357906");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies PLINK/LINKAGE .ped/.fam pedigrees preserving trio linkage & genotypes (v0.19.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "ped");
    expect(preset).toBeDefined();
    const pedText = preset?.content ?? "";

    expect(detectInputFormat(pedText)).toBe("ped");
    const initialScan = scan(pedText, { profile: "hipaa" });
    expect(initialScan.format).toBe("ped");
    expect(initialScan.findings.some((f) => f.ruleId === "ped-family-id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "ped-individual-id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "ped-birth-date")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "ped-age-over-89")).toBe(true);

    const shifted = deidentify(pedText, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "ped-unit-key",
    });
    expect(shifted.format).toBe("ped");
    expect(shifted.output).not.toContain("FAM-801");
    expect(shifted.output).not.toContain("PROBAND-801");
    expect(shifted.output).not.toContain("PAT-800");
    expect(shifted.output).not.toContain("MAT-799");
    expect(shifted.output).not.toContain("Dr. Marcus Vance");
    expect(shifted.output).not.toContain("mvance@genetics.example.org");
    expect(shifted.output).toContain("1900-01-01");
    expect(shifted.output).toContain("\t90+\tC T");

    // Verify referential linkage across trio rows (proband PID/MAT matches parent IIDs, '0' preserved)
    const rows = shifted.output
      .split("\n")
      .filter((l) => l && !l.startsWith("#"))
      .map((l) => l.split("\t"));
    expect(rows).toHaveLength(3);
    expect(rows[0]?.[0]).toBe(rows[1]?.[0]);
    expect(rows[0]?.[2]).toBe(rows[1]?.[1]);
    expect(rows[0]?.[3]).toBe(rows[2]?.[1]);
    expect(rows[1]?.[2]).toBe("0");
    expect(rows[1]?.[3]).toBe("0");
    expect(rows[0]?.[8]).toBe("C T");

    // MCP check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 119,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: pedText,
          profile: "hipaa",
          mode: "redact",
          format: "ped",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("ped");
    expect(mcpData.output).toContain("\tC C");

    // Compiled CLI E2E check
    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-ped-"));
    try {
      const inFile = path.join(tmpDir, "trio.ped");
      const outFile = path.join(tmpDir, "trio.safe.ped");
      fs.writeFileSync(inFile, pedText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "ped",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("PROBAND-801");
      expect(cliOut).toContain("\tC T");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies GA4GH SAM alignment files preserving genomic coordinates, CIGARs, sequences & RG linkage (v0.20.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "sam");
    expect(preset).toBeDefined();
    const samText = preset?.content ?? "";

    expect(detectInputFormat(samText)).toBe("sam");
    const initialScan = scan(samText, { profile: "hipaa" });
    expect(initialScan.format).toBe("sam");
    expect(initialScan.findings.some((f) => f.ruleId === "sam-read-group-sample")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "sam-read-group-date")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "sam-read-group-center")).toBe(true);

    const shifted = deidentify(samText, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "sam-unit-key",
    });
    expect(shifted.format).toBe("sam");
    expect(shifted.output).not.toContain("PAT-904");
    expect(shifted.output).not.toContain("RG-PT-904");
    expect(shifted.output).not.toContain("St. Jude Genomics Lab");
    expect(shifted.output).not.toContain("Dr. Elena Vance");
    expect(shifted.output).not.toContain("evance@genomics.example.org");
    expect(shifted.output).not.toContain("123-45-6789");
    expect(shifted.output).not.toContain("DT:2026-04-12");
    expect(shifted.output).toContain("@HD\tVN:1.6\tSO:coordinate");
    expect(shifted.output).toContain("@SQ\tSN:chr17\tLN:83257441\tAS:GRCh38");
    expect(shifted.output).toContain("PL:ILLUMINA");
    expect(shifted.output).toContain("PI:320");
    expect(shifted.output).toContain(
      "READ001\t99\tchr17\t43094464\t60\t150M\t=\t43094610\t296\tACGTACGT\tFFFFFFFF\tNM:i:0\tRG:Z:",
    );

    // Verify referential RG:Z linkage matches @RG ID token
    const rgHeader = shifted.output.split("\n").find((l) => l.startsWith("@RG\t")) ?? "";
    const rgIdMatch = rgHeader.match(/\tID:([^\t]+)/);
    expect(rgIdMatch).not.toBeNull();
    const mappedRgId = rgIdMatch?.[1] ?? "";
    expect(shifted.output).toContain(`\tRG:Z:${mappedRgId}`);

    // MCP & CLI --format sam E2E check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 120,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: samText,
          profile: "hipaa",
          mode: "redact",
          format: "sam",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("sam");
    expect(mcpData.output).toContain("chr17\t43094464\t60\t150M");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-sam-"));
    try {
      const inFile = path.join(tmpDir, "aligned.sam");
      const outFile = path.join(tmpDir, "aligned.safe.sam");
      fs.writeFileSync(inFile, samText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "sam",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("PAT-904");
      expect(cliOut).toContain("chr17\t43094464\t60\t150M");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies IHE ATNA AuditMessage XML preserving audit taxonomy & EventID codes (v0.21.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "atna");
    expect(preset).toBeDefined();
    const atnaXml = preset?.content ?? "";

    expect(detectInputFormat(atnaXml)).toBe("atna");
    const initialScan = scan(atnaXml, { profile: "hipaa" });
    expect(initialScan.format).toBe("atna");
    expect(initialScan.findings.some((f) => f.ruleId === "atna-event-datetime")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "atna-participant-object-id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "atna-participant-query-b64")).toBe(true);

    const shifted = deidentify(atnaXml, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "atna-unit-key",
    });
    expect(shifted.format).toBe("atna");
    expect(shifted.output).not.toContain("dr.elena.vance@hospital.org");
    expect(shifted.output).not.toContain("Dr. Elena Vance");
    expect(shifted.output).not.toContain("10.24.88.19");
    expect(shifted.output).not.toContain("Metro-General-EHR");
    expect(shifted.output).not.toContain("PAT-77891");
    expect(shifted.output).not.toContain("Sarah Connor");
    expect(shifted.output).not.toContain("2026-04-18");
    expect(shifted.output).toContain('EventActionCode="R"');
    expect(shifted.output).toContain('EventOutcomeIndicator="0"');
    expect(shifted.output).toContain('code="110112" codeSystemName="DCM" displayName="Query"');
    expect(shifted.output).toContain('ParticipantObjectID="Patient/');

    // Verify Base64 Query was decoded, scrubbed cleanly, and re-encoded without raw PAT-77891 or 1965-05-12
    const queryMatch = shifted.output.match(
      /<ParticipantObjectQuery>([^<]+)<\/ParticipantObjectQuery>/,
    );
    expect(queryMatch).not.toBeNull();
    const decodedQuery = Buffer.from(queryMatch?.[1] ?? "", "base64").toString("utf-8");
    expect(decodedQuery).not.toContain("PAT-77891");
    expect(decodedQuery).not.toContain("1965-05-12");
    expect(decodedQuery).toContain("/fhir/Patient/");

    // MCP & CLI --format atna E2E check
    const mcpResp = handleMcpRequest({
      jsonrpc: "2.0",
      id: 121,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: atnaXml,
          profile: "hipaa",
          mode: "redact",
          format: "atna",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("atna");
    expect(mcpData.output).toContain('displayName="PIX Query"');

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-atna-"));
    try {
      const inFile = path.join(tmpDir, "audit.xml");
      const outFile = path.join(tmpDir, "audit.safe.xml");
      fs.writeFileSync(inFile, atnaXml, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "atna",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("Sarah Connor");
      expect(cliOut).toContain('EventActionCode="R"');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies GA4GH Beacon v2 JSON preserving ontologies & variants while capping >89 age (v0.22.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "beacon");
    expect(preset).toBeDefined();
    const beaconJson = preset?.content ?? "";

    expect(detectInputFormat(beaconJson)).toBe("beacon");
    const initialScan = scan(beaconJson, { profile: "hipaa" });
    expect(initialScan.format).toBe("beacon");
    expect(initialScan.findings.some((f) => f.ruleId === "beacon-individual-id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "beacon-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "beacon-geographic-origin")).toBe(true);

    const shifted = deidentify(beaconJson, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "beacon-unit-key",
      referenceYear: 2026,
    });
    expect(shifted.format).toBe("beacon");
    expect(shifted.findings.length).toBeGreaterThanOrEqual(8);
    expect(shifted.output).not.toContain("PAT-VANCE-1934");
    expect(shifted.output).not.toContain("SPEC-TUMOR-88412");
    expect(shifted.output).not.toContain("MRN-88412");
    expect(shifted.output).not.toContain("eleanor.vance@example.org");
    expect(shifted.output).not.toContain("Boston, MA 02114");
    expect(shifted.output).not.toContain("P92Y");
    expect(shifted.output).toContain("P90Y");
    expect(shifted.output).toContain("NCIT:C16576");
    expect(shifted.output).toContain("MONDO:0007254");
    expect(shifted.output).toContain("HP:0003002");
    expect(shifted.output).toContain("UBERON:0000310");
    expect(shifted.output).toContain("17:43094464:G:A");

    // Cross-collection referential integrity: individualId & biosampleId map identically across resultSets & collections
    const parsedOut = JSON.parse(shifted.output) as {
      response: {
        resultSets: Array<{
          id: string;
          results: Array<{ id: string; info: { biosampleId: string } }>;
        }>;
        collections: Array<{ id: string; individualId: string }>;
      };
    };
    const remappedInd = parsedOut.response.resultSets[0]?.results[0]?.id;
    const remappedBio = parsedOut.response.resultSets[0]?.results[0]?.info.biosampleId;
    expect(remappedInd).toMatch(/^\[PATIENT_\d+\]$/);
    expect(remappedBio).toMatch(/^\[MRN_\d+\]$/);
    expect(parsedOut.response.resultSets[0]?.id).toBe("cohort-brca1");
    expect(parsedOut.response.collections[0]?.individualId).toBe(remappedInd);
    expect(parsedOut.response.collections[0]?.id).toBe(remappedBio);

    const mcpRes = handleMcpRequest({
      jsonrpc: "2.0",
      id: 22,
      method: "tools/call",
      params: {
        name: "phiguard_deidentify",
        arguments: {
          content: beaconJson,
          profile: "hipaa",
          mode: "redact",
          format: "beacon",
        },
      },
    });
    const mcpData = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("beacon");
    expect(mcpData.output).toContain("MONDO:0007254");
    expect(mcpData.output).not.toContain("PAT-VANCE-1934");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-beacon-"));
    try {
      const inFile = path.join(tmpDir, "beacon.json");
      const outFile = path.join(tmpDir, "beacon.safe.json");
      fs.writeFileSync(inFile, beaconJson, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "beacon",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("PAT-VANCE-1934");
      expect(cliOut).toContain("17:43094464:G:A");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies UN/EDIFACT healthcare EDI preserving LOINC/ICD10/VAL codes (v0.23.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "edifact");
    expect(preset).toBeDefined();
    const edi = preset?.content ?? "";

    expect(detectInputFormat(edi)).toBe("edifact");
    const initialScan = scan(edi, { profile: "hipaa" });
    expect(initialScan.format).toBe("edifact");
    expect(initialScan.findings.some((f) => f.ruleId === "edifact-pna-id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "edifact-pna-name")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "edifact-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "edifact-adr-line")).toBe(true);

    const shifted = deidentify(edi, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "edifact-unit-key",
      referenceYear: 2026,
    });
    expect(shifted.format).toBe("edifact");
    expect(shifted.output).not.toContain("EU-PAT-193402");
    expect(shifted.output).not.toContain("Vance");
    expect(shifted.output).not.toContain("Elena");
    expect(shifted.output).not.toContain("19340512");
    expect(shifted.output).not.toContain("742 Evergreen Terrace");
    expect(shifted.output).not.toContain("elena.vance@clinicmail.org");
    expect(shifted.output).not.toContain("617-555-0194");
    // Clinical laboratory & diagnostic segments are preserved intact
    expect(shifted.output).toContain("UNA:+.? '");
    expect(shifted.output).toContain("UNH+MSG0001+MEDRPT:D:01B:UN:HIM001'");
    expect(shifted.output).toContain("RFF+TN:SPEC-992140'");
    expect(shifted.output).toContain("DTM+329:19000101:102'");
    expect(shifted.output).toContain("LAB+1+LOINC:718-7:Hemoglobin'");
    expect(shifted.output).toContain("VAL+13.4+g/dL'");
    expect(shifted.output).toContain("CIN+DEF+ICD10:D50.9:Iron deficiency anemia'");
    const redacted = deidentify(edi, { profile: "hipaa", mode: "redact" });
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    const mcpRes = handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 230,
        method: "tools/call",
        params: {
          name: "phiguard_deidentify",
          arguments: {
            content: edi,
            profile: "hipaa",
            mode: "redact",
            format: "edifact",
          },
        },
      },
      "0.23.0",
    );
    const mcpData = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("edifact");
    expect(mcpData.output).toContain("LOINC:718-7:Hemoglobin");
    expect(mcpData.output).not.toContain("EU-PAT-193402");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-edifact-"));
    try {
      const inFile = path.join(tmpDir, "medrpt.edi");
      const outFile = path.join(tmpDir, "medrpt.safe.edi");
      fs.writeFileSync(inFile, edi, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "edifact",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("EU-PAT-193402");
      expect(cliOut).toContain("ICD10:D50.9:Iron deficiency anemia");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies NCI GDC/TCGA somatic MAF cohorts preserving variants while capping >89 age (v0.24.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "maf");
    expect(preset).toBeDefined();
    const maf = preset?.content ?? "";

    expect(detectInputFormat(maf)).toBe("maf");
    const initialScan = scan(maf, { profile: "hipaa" });
    expect(initialScan.format).toBe("maf");
    expect(initialScan.findings.some((f) => f.ruleId === "maf-sample-barcode")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "maf-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "maf-header-date")).toBe(true);

    const shifted = deidentify(maf, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "maf-unit-key",
      referenceYear: 2026,
    });
    expect(shifted.format).toBe("maf");
    expect(shifted.output).not.toContain("TCGA-AB-2805-01A-01D-0739-09");
    expect(shifted.output).not.toContain("SUB-VANCE-1934");
    expect(shifted.output).not.toContain("Elena Vance");
    expect(shifted.output).not.toContain("1934-05-12");
    expect(shifted.output).not.toContain("marcus.bell@oncology-center.org");
    expect(shifted.output).not.toContain("617-555-0194");
    expect(shifted.output).toContain("#version 2.4");
    expect(shifted.output).toContain("1900-01-01\t90+");
    expect(shifted.output).toContain("TP53\t7157");
    expect(shifted.output).toContain("rs28934576");
    expect(shifted.output).toContain("EGFR\t1956");

    const redacted = deidentify(maf, { profile: "hipaa", mode: "redact" });
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    const mcpRes = handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 240,
        method: "tools/call",
        params: {
          name: "phiguard_deidentify",
          arguments: {
            content: maf,
            profile: "hipaa",
            mode: "redact",
            format: "maf",
          },
        },
      },
      "0.24.0",
    );
    const mcpData = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("maf");
    expect(mcpData.output).toContain("TP53\t7157");
    expect(mcpData.output).not.toContain("SUB-VANCE-1934");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-maf-"));
    try {
      const inFile = path.join(tmpDir, "cohort.maf");
      const outFile = path.join(tmpDir, "cohort.safe.maf");
      fs.writeFileSync(inFile, maf, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "maf",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("TCGA-AB-2805-01A-01D-0739-09");
      expect(cliOut).toContain("rs121434568");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies HUPO-PSI mzTab proteomics files preserving UniProt & PRT rows (v0.25.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "mztab");
    expect(preset).toBeDefined();
    const mztab = preset?.content ?? "";

    expect(detectInputFormat(mztab)).toBe("mztab");
    const initialScan = scan(mztab, { profile: "hipaa" });
    expect(initialScan.format).toBe("mztab");
    expect(initialScan.findings.some((f) => f.ruleId === "mztab-contact-name")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mztab-contact-email")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mztab-ms-run-location")).toBe(true);

    const redacted = deidentify(mztab, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("mztab");
    expect(redacted.output).not.toContain("Elena Vance");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("marcus.bell@nordic-biomarkers.org");
    expect(redacted.output).not.toContain("617-555-0194");
    expect(redacted.output).not.toContain("Elena_Vance_MRN884120");
    expect(redacted.output).toContain("MTD\tmzTab-version\t1.0.0");
    expect(redacted.output).toContain("[NEWT, 9606, Homo sapiens (Human), ]");
    expect(redacted.output).toContain("file:///redacted/ms_run_1_location.mzML");
    expect(redacted.output).toContain(
      "PRT\tP04637\tCellular tumor antigen p53\t9606\tHomo sapiens\tUniProtKB\t2025_01\t42150.8",
    );
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    const mcpRes = handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 250,
        method: "tools/call",
        params: {
          name: "phiguard_deidentify",
          arguments: {
            content: mztab,
            profile: "hipaa",
            mode: "redact",
            format: "mztab",
          },
        },
      },
      "0.25.0",
    );
    const mcpData = JSON.parse(
      (mcpRes?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "{}",
    ) as { format: string; output: string };
    expect(mcpData.format).toBe("mztab");
    expect(mcpData.output).toContain("PRT\tP04637");
    expect(mcpData.output).not.toContain("MRN-884120");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-mztab-"));
    try {
      const inFile = path.join(tmpDir, "study.mztab");
      const outFile = path.join(tmpDir, "study.safe.mztab");
      fs.writeFileSync(inFile, mztab, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "mztab",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("marcus.bell@nordic-biomarkers.org");
      expect(cliOut).toContain("PRT\tP04637");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies BioC Clinical NLP XML/JSON corpora preserving MeSH ontologies (v0.26.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "bioc");
    expect(preset).toBeDefined();
    const biocXml = preset?.content ?? "";

    expect(detectInputFormat(biocXml)).toBe("bioc");
    const initialScan = scan(biocXml, { profile: "hipaa" });
    expect(initialScan.format).toBe("bioc");
    expect(initialScan.findings.some((f) => f.ruleId === "bioc-document-id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "bioc-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "bioc-phi-annotation")).toBe(true);

    const redacted = deidentify(biocXml, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("bioc");
    expect(redacted.output).not.toContain("SUBJ-VANCE-1934");
    expect(redacted.output).not.toContain("Elena Vance");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("Nordic General Hospital");
    expect(redacted.output).not.toContain("1934-05-12");
    expect(redacted.output).not.toContain("617-555-0194");
    expect(redacted.output).toContain("MESH:D015470");
    expect(redacted.output).toContain("Acute Myeloid Leukemia");
    expect(redacted.output).toContain("90+");
    expect(scan(redacted.output, { profile: "hipaa" }).summary.score).toBe(100);

    const biocJson = JSON.stringify({
      source: "n2c2-json",
      documents: [
        {
          id: "SUBJ-884",
          infons: {
            patient_name: "Elena Vance",
            dob: "1934-05-12",
            hospital: "Nordic General Hospital",
          },
          passages: [
            {
              offset: 0,
              text: "Elena Vance seen at Nordic General Hospital for Acute Myeloid Leukemia.",
              annotations: [
                { infons: { type: "PATIENT" }, text: "Elena Vance" },
                {
                  infons: { type: "Disease", identifier: "MESH:D015470" },
                  text: "Acute Myeloid Leukemia",
                },
              ],
            },
          ],
        },
      ],
    });
    expect(detectInputFormat(biocJson)).toBe("bioc");
    const cleanJson = deidentify(biocJson, { profile: "hipaa", mode: "redact" });
    expect(cleanJson.output).not.toContain("Elena Vance");
    expect(cleanJson.output).not.toContain("SUBJ-884");
    expect(cleanJson.output).toContain("MESH:D015470");
    expect(cleanJson.output).toContain("Acute Myeloid Leukemia");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-bioc-"));
    try {
      const inFile = path.join(tmpDir, "notes.bioc");
      const outFile = path.join(tmpDir, "notes.safe.bioc");
      fs.writeFileSync(inFile, biocXml, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "bioc",
          "--profile",
          "hipaa",
          "--mode",
          "redact",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("SUBJ-VANCE-1934");
      expect(cliOut).toContain("MESH:D015470");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies i2b2 PDO XML exports preserving LOINC/ICD10 codes & numeric results (v0.27.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "i2b2");
    expect(preset).toBeDefined();
    const pdoXml = preset?.content ?? "";

    expect(detectInputFormat(pdoXml)).toBe("i2b2");
    const initialScan = scan(pdoXml, { profile: "hipaa" });
    expect(initialScan.format).toBe("i2b2");
    expect(initialScan.findings.some((f) => f.ruleId === "i2b2-patient_id")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "i2b2-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "i2b2-cross-field-leak")).toBe(true);

    const redacted = deidentify(pdoXml, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("i2b2");
    expect(redacted.output).not.toContain("MRN-9928471");
    expect(redacted.output).not.toContain("Vance, Elena");
    expect(redacted.output).not.toContain("Elena Vance");
    expect(redacted.output).not.toContain("ENC-88412");
    expect(redacted.output).not.toContain("Dr. Marcus Bell");
    expect(redacted.output).not.toContain("Mass General Brigham Floor 7");
    expect(redacted.output).toContain('<param column="birth_date">1900-01-01</param>');
    expect(redacted.output).toContain('<param column="age_in_years_num">90+</param>');
    expect(redacted.output).toContain("<concept_cd>LOINC:2339-0</concept_cd>");
    expect(redacted.output).toContain("<nval_num>118.4</nval_num>");
    expect(redacted.output).toContain("<units_cd>mg/dL</units_cd>");

    const shifted = deidentify(pdoXml, {
      profile: "hipaa",
      mode: "date-shift",
      secret: "i2b2-secret",
      referenceYear: 2026,
    });
    expect(shifted.output).not.toContain("2025-03-14");
    expect(shifted.output).toContain("LOINC:2339-0");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-i2b2-"));
    try {
      const inFile = path.join(tmpDir, "cohort.pdo");
      const outFile = path.join(tmpDir, "cohort.safe.pdo");
      fs.writeFileSync(inFile, pdoXml, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "i2b2",
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("MRN-9928471");
      expect(cliOut).toContain("<concept_cd>LOINC:2339-0</concept_cd>");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies SDRF-Proteomics TSV metadata preserving ontology & instrument columns (v0.28.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "sdrf");
    expect(preset).toBeDefined();
    const sdrfTsv = preset?.content ?? "";

    expect(detectInputFormat(sdrfTsv)).toBe("sdrf");
    const initialScan = scan(sdrfTsv, { profile: "hipaa" });
    expect(initialScan.format).toBe("sdrf");
    expect(initialScan.findings.some((f) => f.ruleId === "sdrf-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "sdrf-local-file-path")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "sdrf-cross-field-leak")).toBe(true);

    const redacted = deidentify(sdrfTsv, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("sdrf");
    expect(redacted.output).not.toContain("Vance, Elena");
    expect(redacted.output).not.toContain("Elena Vance");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("Dr. Marcus Bell");
    expect(redacted.output).not.toContain("m.bell@nordichospital.org");
    expect(redacted.output).not.toContain("Nordic Brain Biobank");
    expect(redacted.output).not.toContain("C:\\Users\\mbell");
    expect(redacted.output).toContain("90+Y");
    expect(redacted.output).toContain("1900-01-01");
    expect(redacted.output).toContain("Homo sapiens");
    expect(redacted.output).toContain("Alzheimer disease");
    expect(redacted.output).toContain("Orbitrap Exploris 480");
    expect(redacted.output).toContain("/redacted/Vance_Elena_MRN884120.raw");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-sdrf-"));
    try {
      const inFile = path.join(tmpDir, "cohort.sdrf");
      const outFile = path.join(tmpDir, "cohort.safe.sdrf");
      fs.writeFileSync(inFile, sdrfTsv, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "sdrf",
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("MRN-884120");
      expect(cliOut).toContain("Orbitrap Exploris 480");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies HUPO-PSI mzIdentML (.mzid) XML preserving DBSequence & PeptideSequence (v0.29.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "mzid");
    expect(preset).toBeDefined();
    const mzidXml = preset?.content ?? "";

    expect(detectInputFormat(mzidXml)).toBe("mzid");
    const initialScan = scan(mzidXml, { profile: "hipaa" });
    expect(initialScan.format).toBe("mzid");
    expect(initialScan.findings.some((f) => f.ruleId === "mzid-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mzid-local-file-path")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mzid-cross-field-leak")).toBe(true);

    const redacted = deidentify(mzidXml, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("mzid");
    expect(redacted.output).not.toContain("Elena");
    expect(redacted.output).not.toContain("Vance");
    expect(redacted.output).not.toContain("Marcus");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("e.vance@nordicproteomics.org");
    expect(redacted.output).not.toContain("Nordic Precision Proteomics Core");
    expect(redacted.output).not.toContain("C:\\Users\\mbell");
    expect(redacted.output).toContain("90+");
    expect(redacted.output).toContain("1900-01-01T00:00:00");
    expect(redacted.output).toContain("P04637");
    expect(redacted.output).toContain("SPLPSQAMDDLMLSPDDIEQWFTEDPGPDEAPR");
    expect(redacted.output).toContain("Orbitrap Exploris 480");
    expect(redacted.output).toContain('MS-GF:QValue" value="0.0021"');

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-mzid-"));
    try {
      const inFile = path.join(tmpDir, "cohort.mzid");
      const outFile = path.join(tmpDir, "cohort.safe.mzid");
      fs.writeFileSync(inFile, mzidXml, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "mzid",
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("MRN-884120");
      expect(cliOut).toContain("SPLPSQAMDDLMLSPDDIEQWFTEDPGPDEAPR");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies Sequence Ontology GFF3 (.gff3) annotations preserving TP53 & coordinates (v0.30.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "gff3");
    expect(preset).toBeDefined();
    const gff3Text = preset?.content ?? "";

    expect(detectInputFormat(gff3Text)).toBe("gff3");
    const initialScan = scan(gff3Text, { profile: "hipaa" });
    expect(initialScan.format).toBe("gff3");
    expect(initialScan.findings.some((f) => f.ruleId === "gff3-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "gff3-local-file-path")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "gff3-cross-field-leak")).toBe(true);

    const redacted = deidentify(gff3Text, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("gff3");
    expect(redacted.output).not.toContain("Elena");
    expect(redacted.output).not.toContain("Vance");
    expect(redacted.output).not.toContain("Marcus");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("Nordic Precision Oncology Core");
    expect(redacted.output).not.toContain("C:\\Users\\mbell");
    expect(redacted.output).not.toContain("/Users/mbell");
    expect(redacted.output).toContain("90+");
    expect(redacted.output).toContain("1900-01-01");
    expect(redacted.output).toContain("chr17\tensembl\tgene\t7661779\t7687550");
    expect(redacted.output).toContain("ID=gene:TP53;Name=TP53;Dbxref=HGNC:11998");
    expect(redacted.output).toContain("ENST00000269305");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-gff3-"));
    try {
      const inFile = path.join(tmpDir, "cohort.gff3");
      const outFile = path.join(tmpDir, "cohort.safe.gff3");
      fs.writeFileSync(inFile, gff3Text, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "gff3",
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("MRN-884120");
      expect(cliOut).toContain("Dbxref=HGNC:11998");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies HUPO-PSI mzML (.mzML) mass spectrometry XML preserving MSn spectra & ion m/z (v0.31.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "mzml");
    expect(preset).toBeDefined();
    const mzmlText = preset?.content ?? "";

    expect(detectInputFormat(mzmlText)).toBe("mzml");
    const initialScan = scan(mzmlText, { profile: "hipaa" });
    expect(initialScan.format).toBe("mzml");
    expect(initialScan.findings.some((f) => f.ruleId === "mzml-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mzml-local-file-path")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mzml-cross-field-leak")).toBe(true);

    const redacted = deidentify(mzmlText, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("mzml");
    expect(redacted.output).not.toContain("Elena");
    expect(redacted.output).not.toContain("Vance");
    expect(redacted.output).not.toContain("Marcus");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("Nordic Precision Proteomics Core");
    expect(redacted.output).not.toContain("C:\\Users\\mbell");
    expect(redacted.output).toContain("90+");
    expect(redacted.output).toContain("1900-01-01");
    expect(redacted.output).toContain(
      '<cvParam cvRef="MS" accession="MS:1000511" name="ms level" value="2"/>',
    );
    expect(redacted.output).toContain(
      '<cvParam cvRef="MS" accession="MS:1000744" name="selected ion m/z" value="610.285"/>',
    );
    expect(redacted.output).toContain("<binary>AAAAAAAAWUAAAAAAAABZQAAAAAAAAFlA</binary>");

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-mzml-"));
    try {
      const inFile = path.join(tmpDir, "cohort.mzml");
      const outFile = path.join(tmpDir, "cohort.safe.mzml");
      fs.writeFileSync(inFile, mzmlText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "mzml",
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("MRN-884120");
      expect(cliOut).toContain('accession="MS:1000744"');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies TPP/ProteoWizard PepXML (.pep.xml) preserving peptide & P04637 PSMs (v0.32.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "pepxml");
    expect(preset).toBeDefined();
    const pepText = preset?.content ?? "";

    expect(detectInputFormat(pepText)).toBe("pepxml");
    const initialScan = scan(pepText, { profile: "hipaa" });
    expect(initialScan.format).toBe("pepxml");
    expect(initialScan.findings.some((f) => f.ruleId === "pepxml-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "pepxml-local-file-path")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "pepxml-cross-field-leak")).toBe(true);

    const redacted = deidentify(pepText, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("pepxml");
    expect(redacted.output).not.toContain("Elena");
    expect(redacted.output).not.toContain("Vance");
    expect(redacted.output).not.toContain("Marcus");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("Nordic Precision Proteomics Core");
    expect(redacted.output).not.toContain("C:\\Users\\mbell");
    expect(redacted.output).toContain("90+");
    expect(redacted.output).toContain("1900-01-01");
    expect(redacted.output).toContain('peptide="SPLPSQAMDDLMLSPDDIEQWFTEDPGPDEAPR"');
    expect(redacted.output).toContain('protein="sp|P04637|P53_HUMAN"');
    expect(redacted.output).toContain('<search_score name="expect" value="0.0012"/>');

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-pepxml-"));
    try {
      const inFile = path.join(tmpDir, "cohort.pepxml");
      const outFile = path.join(tmpDir, "cohort.safe.pepxml");
      fs.writeFileSync(inFile, pepText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "pepxml",
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("MRN-884120");
      expect(cliOut).toContain("sp|P04637|P53_HUMAN");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies HUPO-PSI Mascot Generic Format (.mgf) preserving PEPMASS & peaks (v0.33.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "mgf");
    expect(preset).toBeDefined();
    const mgfText = preset?.content ?? "";

    expect(detectInputFormat(mgfText)).toBe("mgf");
    const initialScan = scan(mgfText, { profile: "hipaa" });
    expect(initialScan.format).toBe("mgf");
    expect(initialScan.findings.some((f) => f.ruleId === "mgf-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mgf-local-file-path")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mgf-cross-field-leak")).toBe(true);

    const redacted = deidentify(mgfText, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("mgf");
    expect(redacted.output).not.toContain("Elena");
    expect(redacted.output).not.toContain("Vance");
    expect(redacted.output).not.toContain("Marcus");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("C:\\Users\\mbell");
    expect(redacted.output).toContain("90+");
    expect(redacted.output).toContain("1900-01-01");
    expect(redacted.output).toContain("BEGIN IONS");
    expect(redacted.output).toContain("PEPMASS=1219.5521 48200.0");
    expect(redacted.output).toContain("CHARGE=3+");
    expect(redacted.output).toContain("548.2941 9410.2");
    expect(redacted.output).toContain("END IONS");

    // Idempotency check
    const second = deidentify(redacted.output, { profile: "hipaa", mode: "redact" });
    expect(second.findings.length).toBe(0);

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-mgf-"));
    try {
      const inFile = path.join(tmpDir, "cohort.mgf");
      const outFile = path.join(tmpDir, "cohort.safe.mgf");
      fs.writeFileSync(inFile, mgfText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "mgf",
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("MRN-884120");
      expect(cliOut).toContain("PEPMASS=1219.5521 48200.0");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies ISB Sashimi mzXML (.mzXML) preserving precursorMz & Base64 peaks (v0.34.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "mzxml");
    expect(preset).toBeDefined();
    const mzxmlText = preset?.content ?? "";

    expect(detectInputFormat(mzxmlText)).toBe("mzxml");
    const initialScan = scan(mzxmlText, { profile: "hipaa" });
    expect(initialScan.format).toBe("mzxml");
    expect(initialScan.findings.some((f) => f.ruleId === "mzxml-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mzxml-local-file-path")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "mzxml-cross-field-leak")).toBe(true);

    const redacted = deidentify(mzxmlText, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("mzxml");
    expect(redacted.output).not.toContain("Elena");
    expect(redacted.output).not.toContain("Vance");
    expect(redacted.output).not.toContain("Marcus");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("C:/Users/mbell");
    expect(redacted.output).toContain("90+");
    expect(redacted.output).toContain("1900-01-01");
    expect(redacted.output).toContain(
      '<precursorMz precursorIntensity="48200.0" precursorCharge="3" activationMethod="HCD">1219.5521</precursorMz>',
    );
    expect(redacted.output).toContain("Q84rSUQAAABDxO06RBMAAA==");

    // Idempotency check
    const second = deidentify(redacted.output, { profile: "hipaa", mode: "redact" });
    expect(second.findings.length).toBe(0);

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-mzxml-"));
    try {
      const inFile = path.join(tmpDir, "cohort.mzxml");
      const outFile = path.join(tmpDir, "cohort.safe.mzxml");
      fs.writeFileSync(inFile, mzxmlText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "mzxml",
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("MRN-884120");
      expect(cliOut).toContain("Q84rSUQAAABDxO06RBMAAA==");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-detects and de-identifies TPP ProtXML (.prot.xml) preserving protein inference & peptide probabilities (v0.35.0)", () => {
    const preset = PLAYGROUND_PRESETS.find((p) => p.id === "protxml");
    expect(preset).toBeDefined();
    const protxmlText = preset?.content ?? "";

    expect(detectInputFormat(protxmlText)).toBe("protxml");
    const initialScan = scan(protxmlText, { profile: "hipaa" });
    expect(initialScan.format).toBe("protxml");
    expect(initialScan.findings.some((f) => f.ruleId === "protxml-age-over-89")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "protxml-local-file-path")).toBe(true);
    expect(initialScan.findings.some((f) => f.ruleId === "protxml-cross-field-leak")).toBe(true);

    const redacted = deidentify(protxmlText, {
      profile: "hipaa",
      mode: "redact",
      referenceYear: 2026,
    });
    expect(redacted.format).toBe("protxml");
    expect(redacted.output).not.toContain("Elena");
    expect(redacted.output).not.toContain("Vance");
    expect(redacted.output).not.toContain("Marcus");
    expect(redacted.output).not.toContain("MRN-884120");
    expect(redacted.output).not.toContain("m.bell@nordicproteomics.org");
    expect(redacted.output).toContain("90+");
    expect(redacted.output).toContain("1900-01-01");
    expect(redacted.output).toContain('protein_name="sp|P04637|P53_HUMAN"');
    expect(redacted.output).toContain('percent_coverage="42.5"');
    expect(redacted.output).toContain('peptide_sequence="SPLPSQAMDDLMLSPDDIEQWFTEDPGPDEAPR"');
    expect(redacted.output).toContain('nsp_adjusted_probability="0.9994"');

    // Idempotency check
    const second = deidentify(redacted.output, { profile: "hipaa", mode: "redact" });
    expect(second.findings.length).toBe(0);

    const cliPath = path.resolve("dist/cli.cjs");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phiguard-protxml-"));
    try {
      const inFile = path.join(tmpDir, "cohort.prot.xml");
      const outFile = path.join(tmpDir, "cohort.safe.prot.xml");
      fs.writeFileSync(inFile, protxmlText, "utf-8");
      execFileSync(
        process.execPath,
        [
          cliPath,
          "clean",
          inFile,
          "--format",
          "protxml",
          "--profile",
          "hipaa",
          "--mode",
          "pseudonymize",
          "-o",
          outFile,
        ],
        { encoding: "utf-8" },
      );
      const cliOut = fs.readFileSync(outFile, "utf-8");
      expect(cliOut).not.toContain("MRN-884120");
      expect(cliOut).toContain('protein_name="sp|P04637|P53_HUMAN"');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
