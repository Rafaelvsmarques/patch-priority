# Interview guide / Guia de entrevistas

Potential roles: junior IT support, operations, governance, software automation, defensive security. This AI-assisted lab does not prove independent mastery or professional security scanner experience.

1. What is an SBOM? An inventory of software components. This project explicitly uses a custom simplified inventory, not an official standard.
2. Why match ecosystem as well as component name? Ecosystems may have similarly named, unrelated packages.
3. Why is 1.10.0 later than 1.2.0? Version comparison is numeric rather than lexical. The lab rejects unsupported versions instead of guessing.
4. What does fixed-exclusive mean? At the supplied fixed version a matching finding no longer applies according to the fictional range.
5. Why is this not CVSS? The score mixes mock severity and invented operational context weights; it does not implement the standard.
6. Why report no matches separately? An incomplete dataset or unsupported identity can miss issues; a no-match result is not evidence of security.
7. How would you validate updates? Check authoritative sources and package history, test changes, plan rollback, use approvals and verify deployed versions.

Exercises: Add a synthetic range and predict the result at the fixed boundary; create two components with the same name from different ecosystems; intentionally introduce duplicate data and inspect validation; explain ranking changes after toggling criticality; write new tests before expanding version syntax.

Accurate résumé summary: "AI-assisted offline Python lab matching fictional component/advisory records, strict validation, deterministic version ranges, explainable risk sorting, CSV reports and automated tests."
