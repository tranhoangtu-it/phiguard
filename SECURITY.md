# Security Policy

## Local-First Guarantee

`phiguard` runs 100% offline with zero runtime dependencies and makes zero network requests. Raw PHI values are never printed in plain CLI tables, Markdown, JUnit XML, or SARIF reports (`maskPhiValue` redacts middle characters in every audit finding).

## Reporting a Vulnerability

If you discover a detector bypass, FHIR edge case, or security issue in `phiguard`:

- Email `tranhoangtu.it@gmail.com` or open a private GitHub Security Advisory on `tranhoangtu-it/phiguard`.
- Do **not** include real patient health records in public issues; use synthetic fixtures only.
