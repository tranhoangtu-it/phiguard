# Contributing to `phiguard`

Contributions across HIPAA Safe Harbor, HL7 FHIR R4/R5 (`US-Core`, `JP-Core`, `VN-Core`), HL7 v2.x, Vietnam MOH QĐ 130/4750 XML, and Japan APPI rules are welcome!

## Development Workflow

```bash
npm install
npm run lint
npm run typecheck
npm run test:run
npm run build:web
```

## Guidelines

- Maintain **0 runtime dependencies** (`dependencies: {}` in `package.json`).
- Keep core detectors, formatters, and cryptographic helpers browser-safe (`src/browser.ts` must bundle cleanly via `npm run build:web` without `node:*` built-ins).
- Never commit real PHI or patient data in tests — generate synthetic checksum-valid test fixtures only.
- Enforce LF (`\n`) line endings and pass `npm run lint` + `npm run typecheck` + `npm run test:run` before opening a PR.
