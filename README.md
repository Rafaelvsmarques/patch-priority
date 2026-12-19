# Patch Priority

**Laboratório de priorização de correções | Offline patch-triage lab**

Protótipo educacional que cruza uma lista de componentes fictícios (inventário estilo SBOM) com avisos **MOCK** fictícios, encontra versões no intervalo afetado e ordena as correções por regras explicáveis. Não consulta CVEs, não avalia vulnerabilidades reais, não executa exploits nem modifica programas.

An educational prototype matching a fictional component inventory with **MOCK** advisories, explaining and sorting findings. It is not a vulnerability scanner and has no live security feeds, network calls, exploits or patch installation.

## Executar / Run

Requisitos: Python 3.10+, sem dependências externas. Execute na raiz do projeto.

Requirements: Python 3.10+, no third-party packages. Run from the project directory.

```sh
python -m patch_priority examples/inventory.json examples/advisories.json
python -m patch_priority examples/inventory.json examples/advisories.json --csv patch-findings.csv
python -m unittest discover -s tests -v
```

The CLI emits JSON to stdout; optional CSV writes to a new path only. Exit 0 means the assessment was produced, **not** that the components are secure. Exit 2 indicates malformed inputs or an IO error. The CSV cannot overwrite an existing file.

## Exemplo / Demo

The included inventory contains four fictional components and four fictional advisories. The demonstration produces three matched findings, two matched components, and two components with no mock match. The latter are **not** certified safe.

| Priority | Example finding | Score |
| --- | --- | ---: |
| P1 | MOCK-001 | 13.5 |
| P2 | MOCK-003 | 7.4 |
| P3 | MOCK-004 | 6.0 |

These values describe the fictional dataset only; they are not CVSS scores, actual security findings, or real-world likelihood estimates.

## Rules / Regras

Exact lowercase package name and ecosystem must match. Version comparison is numeric canonical `major.minor.patch`, with `introduced` inclusive and `fixed` exclusive. If `fixed` is null, the range is open-ended with no fictional fixed version supplied.

Risk score (custom educational scale 0–15):

- Fictional severity: 0–10, one decimal.
- Internet exposure: +2.
- Business criticality: +1.
- Fictional observed exploitation flag: +2.
- P1 ≥10; P2 7–9.9; P3 4–6.9; P4 less than 4.

Each finding presents score components, matched range, and a suggested review action. Actual remediation requires human validation.

## Architecture / Arquitetura

```mermaid
flowchart LR
    I[Fictional inventory] --> V[Strict validation]
    A[Fictional MOCK advisories] --> V
    V --> M[Identity and numeric version matching]
    M --> R[Explainable priority rules]
    R --> J[JSON summary]
    R --> C[Optional create-only CSV]
```

`patch_priority/core.py` validates structured inputs and implements matching, scoring and CSV output. `patch_priority/__main__.py` exposes the CLI. Tests and sample fixtures are versioned here. See [design](docs/ARCHITECTURE.md), [security](SECURITY.md), [AI usage](AI_USAGE.md), and [interview guide](INTERVIEW_GUIDE.md).

## Limitações / Limitations

O formato de inventário é JSON simplificado criado para o laboratório: não implementa o padrão CycloneDX ou SPDX. A comparação não cobre versões pré-release, build metadata, regras de versões específicas por ecossistema, aliases, dependências transitivas, plataformas ou múltiplas faixas por aviso. Pontuação e pesos são hipóteses didáticas, não CVSS/EPSS. Sem dados atualizados, não há como afirmar a presença ou ausência de vulnerabilidades reais.

The input format is custom and is not an SPDX/CycloneDX parser. This is not CVSS/EPSS, package-manager integration, real advisory intelligence, automated remediation, or a compliance control. Actual security work needs verified current advisory feeds and package-specific version semantics, accurate inventory, human triage, tests and change approval.

## Testes / Tests

The test suite uses deterministic mock inputs and covers ordering, interval boundaries, invalid schemas, duplicate records, unsupported versions, score limits, deterministic output and CLI/CSV behavior. See [local test record](docs/TEST_RESULTS.md). Hosted CI configuration is included; remote CI results must be verified separately.

MIT License.
