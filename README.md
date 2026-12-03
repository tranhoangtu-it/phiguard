<div align="center">

# phiguard

**Zero-dependency PHI de-identification, pseudonymization, and compliance guardrails for HL7 FHIR R4/R5, HL7 v2.x, Vietnam MOH QĐ 130/4750 BHYT XML, Japan APPI / JP-Core, and US HIPAA Safe Harbor — 100% offline.**

[![CI](https://github.com/tranhoangtu-it/phiguard/actions/workflows/ci.yml/badge.svg)](https://github.com/tranhoangtu-it/phiguard/actions/workflows/ci.yml)
[![Live Playground](https://img.shields.io/badge/Live_Playground-100%25_Offline-10B981?style=flat&logo=googlechrome&logoColor=white)](https://tranhoangtu-it.github.io/phiguard/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-10B981.svg)](package.json)
[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg)](package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

```bash
# Install via Homebrew (macOS/Linux), Scoop (Windows), or build locally from source
brew install tranhoangtu-it/tap/phiguard
# or:
git clone https://github.com/tranhoangtu-it/phiguard.git && cd phiguard && npm ci && npm run build
node dist/cli.cjs scan ./clinical-fixtures
```

**[Try the 100% Offline Browser Playground](https://tranhoangtu-it.github.io/phiguard/)** — inspect, de-identify, validate, and re-hydrate FHIR R4 Bundles, HL7v2 messages, and Vietnam QĐ 4750 XML directly in your browser with zero uploads and zero network calls.

<p align="center">
  <img src="assets/quickstart-demo.svg" alt="phiguard CLI and Compliance Demo" width="820" />
</p>

</div>

---

## Why `phiguard`?

Healthcare engineering teams adopting AI agents and building EHR/HIS pipelines hit four immediate failure modes when using generic regex redactors or heavy Python NLP servers:

1. **Broken Clinical Structure** — Naive `[REDACTED]` replacement corrupts FHIR `Bundle` cross-resource `Reference` links (`Patient/123`), shifts pipe positions in HL7 v2 `PID`/`PV1`/`OBX`, and misses Base64-encoded XML inside `<NOIDUNGFILE>` in Vietnam QĐ 4750 `GIAMDINHHS` claims.
2. **Narrative & Edge-Case Leakage** — Stripping `Patient.name` while leaving `Patient.text.div` XHTML narratives, 5-digit ZIP codes in the 17 restricted HIPAA Safe Harbor ZIP-3 areas (`830xx` -> `00000`), or birth years revealing age >89 fails compliance audits.
3. **Lost Context for Downstream AI** — Replacing every person with `[NAME]` destroys co-reference (`[PATIENT_01]` vs `[PRACTITIONER_01]`), and stripping every date destroys length-of-stay intervals unless dates are shifted deterministically per subject.
4. **Zero Cloud Trust for Clinical Data** — Security teams cannot send real or borderline clinical fixtures to commercial APIs or install 40-package dependency trees just to audit prompts, tests, or MCP payloads.

---

## Key Capabilities

| Capability | US HIPAA Safe Harbor | Vietnam MOH QĐ 130/4750 | Japan APPI / JP-Core |
|---|---|---|---|
| **Checksums & Formats** | SSN, NPI (`80840` Luhn), DEA check-digit, Medicare MBI, 17 ZIP-3 regions | 15-char BHYT (42 prefixes), 12-digit CCCD (`001–096`), `+84`/VN phone, `XML1–XML15` + Base64 `<NOIDUNGFILE>` | 12-digit MyNumber (`個人番号` Mod-11), postal `〒`, JP phone, `患者氏名` / `カルテ番号` |
| **FHIR R4/R5 AST & Bulk NDJSON** | Consistent `id`/`Reference` rewriting (JSON Bundles & `.ndjson` `$export` streams), `text.div` XHTML & Base64 `Attachment.data` scrubbing, `meta.security`, `age > 89 -> 1900` | BHYT/CCCD identifiers, localized clinic labels & narrative scrubbing | `JP-Core` patient/practitioner names, Karte IDs, `MyNumber` identifiers |
| **HL7 v2.x (`ADT`/`ORU`)** | Preserves `MSH` encoding delimiters (`|^~\&`) & field alignment; splits `~` repetitions & `^` sub-components (incl. apt/suite & county); scrubs `EVN`, `PID` (`9/20/21/23/29`), `MRG`, `NK1` (`6/16/33/37`), `GT1` (`2/7/8/19`), `IN1` (`12/13/18/19/49`), `IN2`, `PV1`, `ORC`, `OBR`, `OBX`, `SPM` & cross-field/Z-segment known PHI | Free-text & cross-field Vietnamese PHI inside `OBX-5` / `NTE-3` / `Z*` | Free-text & cross-field Japanese PHI inside `OBX-5` / `NTE-3` / `Z*` |
| **De-identification Modes** | `redact`, `pseudonymize` (HMAC-SHA256 `TokenVault`), `date-shift` (exact interval preservation) | Same + round-trip Base64 XML preservation | Same + consistent entity tokens |
| **CI/CD & AI Agent Integration** | SARIF 2.1.0, Markdown, JUnit XML, JSON, `--fail-on`, `--min-score`, GitHub Action `@v1`, Stdio MCP Server | Same | Same |

---

## Quick Start

Install the standalone `cli.cjs` binary via Homebrew (`brew install tranhoangtu-it/tap/phiguard`), Scoop (`scoop bucket add tranhoangtu-it https://github.com/tranhoangtu-it/scoop-bucket && scoop install phiguard`), [GitHub Releases](https://github.com/tranhoangtu-it/phiguard/releases), or clone and build (`git clone https://github.com/tranhoangtu-it/phiguard.git && npm ci && npm run build`, then run `node dist/cli.cjs` wherever `phiguard` is shown below):

```bash
# Audit files or directories across all profiles (exit 1 if >= high severity)
phiguard scan ./fixtures --profile all --fail-on high

# Export SARIF 2.1.0 or Markdown compliance reports
phiguard scan ./fixtures --sarif -o phiguard.sarif
phiguard scan ./fixtures --markdown --summary-only -o COMPLIANCE.md

# De-identify FHIR R4 Bundle with deterministic date shifting & HMAC-signed TokenVault
phiguard clean patient-bundle.json \
  --profile hipaa \
  --mode date-shift \
  --secret "$VAULT_SECRET" \
  --vault-out vault.json \
  -o patient-bundle.safe.json

# Restore authorized records using the HMAC-verified TokenVault
phiguard reidentify patient-bundle.safe.json --vault vault.json --secret "$VAULT_SECRET"

# Clean FHIR Bulk Data ($export .ndjson) preserving cross-line Patient/Encounter references
phiguard clean bulk-export.ndjson --profile hipaa --mode pseudonymize -o bulk-export.safe.ndjson

# Clean clinical EHR CSV/TSV exports while preserving numeric vitals/labs & per-patient date intervals
phiguard clean patient-cohort.csv --profile hipaa --mode date-shift -o patient-cohort.safe.csv

# Clean HL7 C-CDA / CDA R2 clinical documents preserving LOINC codes & template OIDs
phiguard clean discharge-summary.ccda --profile hipaa --mode date-shift -o discharge-summary.safe.ccda

# Clean ASC X12N 837/835/270/271 EDI healthcare claims preserving ISA/GS/ST/SE envelopes, ICD-10 (HI), CPT (SV1) & SE01 counts
phiguard clean claim.x12 --profile hipaa --mode date-shift -o claim.safe.x12

# Clean NCPDP SCRIPT XML e-Prescriptions (NewRx / RxRenewalRequest / RxChangeRequest) preserving NDC/RxNorm drugs & ICD-10 codes
phiguard clean newrx.xml --profile hipaa --mode date-shift -o newrx.safe.xml

# Clean ASTM E1394 / CLSI LIS2-A2 clinical laboratory analyzer frames preserving test IDs, R| results, units & abnormal flags
phiguard clean lab-results.astm --profile hipaa --mode date-shift -o lab-results.safe.astm

# Clean CDISC ODM-XML 1.3 clinical trial / EDC exports preserving ItemOIDs & quantitative endpoints while shifting visit dates per SubjectKey
phiguard clean study-data.odm --profile hipaa --mode date-shift -o study-data.safe.odm

# Clean OHDSI OMOP CDM v5.4 research tables & clinical notes preserving *_concept_id, measurements & longitudinal intervals
phiguard clean omop-cohort.json --profile hipaa --mode date-shift -o omop-cohort.safe.json

# Clean openEHR RM Canonical JSON compositions preserving archetype_node_id, template_id & DV_QUANTITY vitals
phiguard clean openehr-composition.json --profile hipaa --mode date-shift -o openehr-composition.safe.json

# Clean ICH E2B(R2/R3) Pharmacovigilance ICSR safety reports preserving MedDRA codes, medicinal products & onset-to-report intervals
phiguard clean safety-report.e2b --profile hipaa --mode date-shift -o safety-report.safe.e2b

# Clean GA4GH Phenopackets v2 (ISO 4454) clinical genomics packets preserving HPO/MONDO/HGNC/VCF coordinates & age >89 Safe Harbor caps
phiguard clean case.phenopacket --profile hipaa --mode date-shift -o case.safe.phenopacket

# Clean CDISC Dataset-JSON v1.1 / v1.0 clinical trial exports preserving SDTM columns, MedDRA codes & per-subject intervals
phiguard clean ae.djson --profile hipaa --mode date-shift -o ae.safe.djson

# Clean REDCap JSON flat and EAV clinical research exports preserving event arms & numeric measurements while capping ages > 89
phiguard clean redcap-export.json --profile hipaa --mode date-shift -o redcap-export.safe.json

# Clean GA4GH VCF v4.x genomic headers (##fileDate, ##SAMPLE, ##PEDIGREE, sample columns) while preserving variants & genotypes
phiguard clean cohort.vcf --profile hipaa --mode date-shift -o cohort.safe.vcf

# Clean PLINK / LINKAGE .ped/.fam clinical genetics pedigrees preserving parent-child linkage, sex, phenotypes & alleles
phiguard clean trio.ped --profile hipaa --mode date-shift -o trio.safe.ped

# Clean GA4GH SAM clinical alignment files (@RG SM/LB/PU/CN/DT/DS, @PG CL, @CO & RG:Z tags) preserving coordinates, CIGARs, sequences & flags
phiguard clean aligned.sam --profile hipaa --mode date-shift -o aligned.safe.sam

# Clean IHE ATNA AuditMessage XML logs (EventDateTime, ActiveParticipant UserID/IP, AuditSource, ParticipantObjectID/Name & Base64 Query)
phiguard clean atna-audit.xml --profile hipaa --mode date-shift -o atna-audit.safe.xml

# Clean GA4GH Beacon v2 JSON genomic discovery responses (individual/biosample IDs, DOB, >89 age cap, geography & notes) while preserving variants & HPO/MONDO ontologies
phiguard clean beacon-response.json --profile hipaa --mode date-shift -o beacon-response.safe.json

# Clean UN/EDIFACT Healthcare EDI (MEDRPT/MEDREQ/MEDPID: PNA, DTM DOB >89 cap, ADR, COM, RFF MRN & cross-field FTX) preserving LOINC/ICD10/VAL clinical results
phiguard clean medrpt-report.edi --profile hipaa --mode date-shift -o medrpt-report.safe.edi

# Clean NCI GDC/TCGA Somatic MAF (.maf) tumor-normal genomics cohorts (#filedate, TCGA sample barcodes, Case_Submitter_ID, Birth_Date, Age > 89 & cross-field Clinical_Notes) preserving Hugo_Symbol, Chromosome, Start_Position & HGVSp
phiguard clean cohort.maf --profile hipaa --mode date-shift -o cohort.safe.maf

# Clean HUPO-PSI mzTab (.mztab) clinical proteomics/metabolomics biomarker files (MTD contact/affiliation/ms_run paths, >89 age cap & COM comments) preserving UniProt accessions & PRT/PEP quantification rows
phiguard clean study.mztab --profile hipaa --mode redact -o study.safe.mztab

# Clean NCBI/NLM BioC Clinical NLP XML/JSON corpora (<document><id>, infon metadata, PHI NER annotations & passages) preserving Disease/Chemical/Gene MeSH ontologies
phiguard clean n2c2-corpus.bioc.xml --profile hipaa --mode redact -o n2c2-corpus.safe.xml

# Clean i2b2 Patient Data Object (PDO) XML warehouse exports (<patient_id>, <event_id>, <observer_cd>, birth_date, age >89 cap & <observation_blob>) preserving LOINC/ICD10 concept_cd & nval_num
phiguard clean cohort.pdo.xml --profile hipaa --mode pseudonymize -o cohort.safe.pdo.xml

# Clean EMBL-EBI MAGE-TAB SDRF-Proteomics (.sdrf.tsv) sample/assay tables preserving Organism/Disease/Tissue ontologies & Orbitrap instrument metadata
phiguard clean cohort.sdrf.tsv --profile hipaa --mode redact -o cohort.safe.sdrf.tsv

# Clean HUPO-PSI mzIdentML (.mzid) proteomics identification XML preserving DBSequence, PeptideSequence & MS-GF:QValue
phiguard clean cohort.mzid --profile hipaa --mode redact -o cohort.safe.mzid

# Clean Sequence Ontology GFF3 (.gff3) genomic annotations preserving coordinates, TP53 & Dbxref=HGNC:11998
phiguard clean cohort.gff3 --profile hipaa --mode redact -o cohort.safe.gff3

# Clean HUPO-PSI mzML (.mzML) mass spectrometry LC-MS/MS proteomics XML preserving MS1/MSn levels, selected ion m/z & binary spectra
phiguard clean cohort.mzML --profile hipaa --mode redact -o cohort.safe.mzML

# Clean TPP/ProteoWizard PepXML (.pep.xml) proteomics identifications preserving Peptide/Protein (P04637) PSMs & expect scores
phiguard clean cohort.pep.xml --profile hipaa --mode redact -o cohort.safe.pep.xml

# Clean HUPO-PSI Mascot Generic Format (.mgf) LC-MS/MS peak lists preserving PEPMASS, CHARGE, RTINSECONDS & m/z-intensity peaks
phiguard clean cohort.mgf --profile hipaa --mode redact -o cohort.safe.mgf

# Clean ISB Sashimi mzXML (.mzXML) proteomics scans preserving precursorMz & Base64 peaks
phiguard clean cohort.mzXML --profile hipaa --mode redact -o cohort.safe.mzXML

# Clean TPP ProtXML (.prot.xml) protein inference reports preserving probability, percent_coverage & peptide_sequence
phiguard clean cohort.prot.xml --profile hipaa --mode redact -o cohort.safe.prot.xml

# Batch-deidentify an entire directory of clinical files sharing a single TokenVault
phiguard clean-dir ./clinical-fixtures -o ./clinical-safe --vault-out vault.json

# Validate FHIR R4 structural referential integrity + HIPAA Safe Harbor compliance
phiguard validate patient-bundle.safe.json --profile hipaa

# Clean Vietnam MOH QD 4750 BHYT XML (including Base64 NOIDUNGFILE payloads)
phiguard clean claim-4750.xml --profile vn-byt --mode pseudonymize -o claim-4750.safe.xml

# Install Git pre-commit (--staged) + Claude Code PreToolUse PHI blocker + .mcp.json
phiguard guard install

# Generate a dynamic Shields.io compliance badge for your README
phiguard scan ./fixtures --badge
```

---

## Preventative Hooks (`phiguard guard` & `.pre-commit-hooks.yaml`)

Stop unredacted PHI before it enters git history or an AI coding assistant transcript:

- **Pre-commit Framework (`.pre-commit-hooks.yaml`)** — supports `repo: https://github.com/tranhoangtu-it/phiguard` (`phiguard` and `phiguard-hipaa` hooks).
- **Git `pre-commit` Hook** — runs `npx --no-install phiguard scan --staged --fail-on high` automatically on staged clinical fixtures, JSON, HL7, and XML files.
- **Claude Code `PreToolUse` Hook (`phiguard guard-check`)** — evaluates `Read|Edit|Write|MultiEdit|Bash` payloads on stdin and exits with code `2` if high/critical unredacted PHI is present.
- **`.mcp.json` Registration** — configures the stdio `phiguard` MCP server alongside existing servers without overwriting them.

---

## MCP Server (Claude Desktop, Cursor, VS Code, Codex, Gemini CLI)

Expose all 5 local-first guardrails (`phiguard_scan`, `phiguard_deidentify`, `phiguard_reidentify`, `phiguard_validate_fhir`, `phiguard_rules`) over stdio JSON-RPC 2.0:

```json
{
  "mcpServers": {
    "phiguard": {
      "command": "npx",
      "args": ["-y", "phiguard", "mcp"]
    }
  }
}
```

Or manage/install alongside your existing stack via [`mcphub`](https://github.com/tranhoangtu-it/mcphub) and [`mcpman`](https://github.com/tranhoangtu-it/mcpman).

---

## GitHub Action (`@v1`)

```yaml
- name: PHI Compliance Gate
  uses: tranhoangtu-it/phiguard@v1
  with:
    target: "./src"
    profile: "hipaa"
    fail-on: "high"
    sarif-file: "phiguard.sarif"
```

---

## TypeScript / JavaScript SDK (Node & Browser)

```ts
import { deidentify, reidentify, scan, validateFhirHipaa } from "phiguard";

const audit = scan(fhirBundleJson, { profile: "hipaa" });
const { output, vault } = deidentify(fhirBundleJson, {
  profile: "hipaa",
  mode: "pseudonymize",
  secret: "clinic-hmac-key",
});

const validation = validateFhirHipaa(output, "hipaa");
console.log(validation.hipaaCompliant, validation.score); // true, 100

const restored = reidentify(output, vault, "clinic-hmac-key");
```

---

## Related Open-Source Security & Healthcare Tools

- **[`dicomguard`](https://github.com/tranhoangtu-it/dicomguard)** — Zero-dependency binary DICOM Part 10 inspector, NEMA PS3.15 de-identifier, burned-in PHI risk detector & MCP server ([Live Playground](https://tranhoangtu-it.github.io/dicomguard/)).
- **[`clawleak`](https://github.com/tranhoangtu-it/clawleak)** — Find, losslessly redact, and block plaintext API keys/secrets leaked into AI coding agents (`0` deps, 100% offline).
- **[`mcphub`](https://github.com/tranhoangtu-it/mcphub)** — Curated hub & CLI for verified MCP servers.
- **[`mcpman`](https://github.com/tranhoangtu-it/mcpman)** — Universal package manager & security auditor for MCP servers.

---

## License

MIT. See [LICENSE](./LICENSE).
