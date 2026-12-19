# Design record / Registro de arquitetura

## Case study
A fictional operations team needs to reason about which software updates deserve review first. Comparing a flat package list with a local mock advisory collection demonstrates identity matching, risk ranking, and explainability before adopting actual security tooling.

## Input contracts
Both JSON objects must have schema_version 1 and synthetic=true:
- Inventory: components array containing ecosystem (python/javascript/other), lowercase portable name, canonical numeric three-component version, boolean internet_exposed and business_critical.
- Advisory data: advisories array containing id beginning MOCK-, ecosystem, name, introduced and fixed (nullable), severity number [0,10] in 0.1-point precision and boolean exploit_observed_mock.
- 2 MiB limit per input, 1,000 records per collection; strict fields, no duplicate JSON keys, duplicate component versions or advisory IDs.

## ADR-001: offline demonstration
Use Python standard library and custom, explicit synthetic schema for low setup cost. No real advisory feeds or dependency scanning. A future integration should use verified SBOM schemas, issuer trust, authorized feeds, PURL identity and ecosystem-native range comparison.

## ADR-002: deterministic additive policy
Independent severity and context fields add up to a 0–15 custom score. Thresholds determine P1–P4. Transparent additive rules are an interpretable baseline; they are not validated security-risk measurements. Sort by priority, descending score, canonical identity, numeric version and advisory ID to produce deterministic output.

## ADR-003: no automatic change
Output review suggestions, not package-manager commands. A null fixed version explicitly requests review of compensating controls. No mock match is returned separately and is never described as safe. CSV output uses exclusive create. Token validation constrains data-derived spreadsheet cells to safe leading characters.

## Reproducible metrics
Count components, matched components, finding counts, priority distribution, and no-match entries. Tests confirm the hand-labeled fictional baseline. For future evaluation, use reviewed reference cases including false positives/negatives, version range edge cases and runtime measurements; do not extrapolate lab results to operational risk.

## Next work
1. Add more hand-labeled synthetic instances and independent expected-result review.
2. Import a documented official SBOM format and exact PURL identity.
3. Implement ecosystem-native version semantics with reviewed libraries.
4. Track advisory source provenance, fetch time, freshness, confidence and mitigations.
5. Add asset impact review, remediation approval, audit trail and regression checks.
6. Integrate with actual vulnerability-management and change-management tools in a separate controlled environment.

## Commercial hypothesis
Potential target: small IT service teams needing a transparent review queue around mature scanners. Existing security platforms already have significant matching and intelligence capabilities. No customer discovery, deployment, revenue or security effectiveness has been measured. Current lab requires no paid service.
