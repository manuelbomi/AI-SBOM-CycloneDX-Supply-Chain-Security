# AI Software Bill of Materials — CycloneDX & Supply Chain Security

[![SBOM Generation](https://github.com/manuelbomi/AI-SBOM-CycloneDX-Supply-Chain-Security/actions/workflows/sbom-generation.yml/badge.svg)](https://github.com/manuelbomi/AI-SBOM-CycloneDX-Supply-Chain-Security/actions)
[![CycloneDX](https://img.shields.io/badge/CycloneDX-1.6-blue)](https://cyclonedx.org/)
[![SLSA Level 2](https://img.shields.io/badge/SLSA-Level%202-green)](https://slsa.dev/)
[![ISO/IEC 42001](https://img.shields.io/badge/ISO%2FIEC-42001%3A2023-brightgreen)](https://www.iso.org/standard/81230.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A complete reference pipeline for generating, signing, and validating **AI Bills of Materials (AI-BOM)**
for machine learning systems. This covers both the standard software SBOM (what packages and libraries
your container uses) AND the AI-specific ML-BOM (what model weights, datasets, and training parameters
were used).

---

## What is an SBOM and why does it matter for AI?

An **SBOM (Software Bill of Materials)** is a complete inventory of every software component in
your application — like a nutritional label for code. It tells you exactly what libraries, versions,
and licenses are inside your container or Python package.

For AI systems, a standard SBOM is not enough. You also need an **ML-BOM (Machine Learning Bill of
Materials)** that covers:

| Component | Why it matters |
|---|---|
| Model weights file | Was this the model you trained, or a tampered version? |
| Base model lineage | Did you fine-tune from a licensed or unvetted base? |
| Training dataset | Was the data clean? Were privacy rules followed? |
| Evaluation dataset | Was the model evaluated fairly? |
| Fine-tuning parameters | Reproducible model builds need this |
| Known vulnerabilities | Is this model version flagged for safety issues? |

This repo automates all of that in a CI/CD pipeline.

---

## Standards covered

| Standard | How this repo addresses it |
|---|---|
| **ISO/IEC 42001 Annex A.4.2** | Records software resources for AI systems |
| **ISO/IEC 42001 Annex A.6.2.7** | Generates immutable technical documentation for each build |
| **ISO/IEC 42001 Annex A.10** | Tracks third-party suppliers and open-source licenses |
| **SLSA Level 2** | Build provenance attestations via Docker BuildKit |
| **OWASP LLM05** | Supply chain vulnerability scanning of AI dependencies |

---

## Architecture — how the pipeline works

```mermaid
flowchart TD
    A[Developer pushes code] --> B[Docker BuildKit build]
    B --> C[BuildKit generates\nSPDX SBOM natively]
    B --> D[BuildKit generates\nSLSA provenance attestation]
    C --> E[Syft extracts\nadditional CycloneDX SBOM]
    E --> F[Python ML-BOM generator\nsrc/sbom/ml_bom_generator.py]
    F --> G[CycloneDX merge:\ncode-sbom + ml-bom = combined-aibom]
    G --> H[Schema validation\ncyclonedx validate]
    H --> I{Valid?}
    I -- No --> Z[FAIL build]
    I -- Yes --> J[Cosign signs image\n+ attaches attestation]
    J --> K[Grype vulnerability scan\non combined BOM]
    K --> L{Critical CVEs?}
    L -- Yes --> Z2[FAIL build]
    L -- No --> M[Push to registry\nwith signed attestation]
    M --> N[Archive BOM\nto compliance store]

    style A fill:#4A90D9,color:#fff
    style M fill:#27AE60,color:#fff
    style Z fill:#E74C3C,color:#fff
    style Z2 fill:#E74C3C,color:#fff
```

---

## Repository structure

```
AI-SBOM-CycloneDX-Supply-Chain-Security/
│
├── src/
│   ├── sbom/
│   │   ├── generate_sbom.py        ← Runs Syft to produce CycloneDX SBOM
│   │   ├── ml_bom_generator.py     ← Generates the AI/ML-specific BOM section
│   │   └── sbom_validator.py       ← Validates BOM files against CycloneDX schema
│   └── signing/
│       └── cosign_helper.sh        ← Automates image signing + attestation
│
├── templates/
│   ├── ml-bom-template.cdx.json    ← CycloneDX 1.6 ML-BOM template to customise
│   └── software-sbom-template.spdx.json  ← SPDX 2.3 template
│
├── scripts/
│   ├── generate_full_aibom.sh      ← One-shot: generate + merge + validate
│   └── validate_sbom.sh            ← Validate an existing BOM file
│
├── tests/
│   └── test_sbom_generation.py     ← Unit tests for BOM generator
│
├── .github/workflows/
│   ├── sbom-generation.yml         ← Full CI/CD pipeline
│   └── supply-chain-security.yml   ← Dependency vulnerability scanning
│
├── Dockerfile                      ← BuildKit-ready with SBOM and provenance
└── requirements.txt
```

---

## Quick start

### 1 – Generate an ML-BOM for your model

```python
from src.sbom.ml_bom_generator import MLBomGenerator

gen = MLBomGenerator(
    model_name="customer-intent-classifier",
    model_version="2.3.0",
    model_type="classification",
    base_model="bert-base-uncased",
)

gen.add_model_weights(
    file_path="/models/intent-classifier-v2.3.0.bin",
    # SHA-256 of the weights file — auditors use this to verify no tampering
)

gen.add_dataset(
    name="customer-support-corpus",
    version="2026.09",
    classification="CONFIDENTIAL",
    record_count=250_000,
)

bom = gen.build()
bom.save("ml-bom.cdx.json")
print("ML-BOM written to ml-bom.cdx.json")
```

### 2 – Validate a BOM file

```bash
# Validate against the CycloneDX schema
python -m src.sbom.sbom_validator --input ml-bom.cdx.json

# Or use the shell script
./scripts/validate_sbom.sh ml-bom.cdx.json
```

### 3 – Run the full pipeline locally

```bash
# This script: build → sbom → ml-bom → merge → validate → sign
./scripts/generate_full_aibom.sh \
  --image ghcr.io/manuelbomi/my-ai-service:v1.0.0 \
  --ml-bom ml-bom.cdx.json \
  --output combined-aibom.cdx.json
```

---

## Understanding the CycloneDX ML-BOM format

CycloneDX is an OWASP standard for software transparency. Version 1.6+ adds native support for
AI/ML components. Here is the key structure of a minimal ML-BOM:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:a1b2c3d4-...",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-17T10:00:00Z",
    "component": {
      "type": "application",
      "name": "my-ai-service",
      "version": "2.1.0"
    }
  },
  "components": [
    {
      "type": "machine-learning-model",
      "bom-ref": "model-v1",
      "name": "customer-intent-classifier",
      "version": "2.3.0",
      "hashes": [
        { "alg": "SHA-256", "content": "abc123..." }
      ],
      "modelCard": {
        "modelParameters": {
          "task": "classification",
          "architectureFamily": "transformer",
          "datasets": [ { "ref": "train-data-v1" } ]
        },
        "considerations": {
          "outOfScopeUses": [ "autonomous financial decisions" ],
          "ethicalConsiderations": [ "Reviewed for demographic bias annually" ]
        }
      }
    },
    {
      "type": "data",
      "bom-ref": "train-data-v1",
      "name": "customer-support-corpus",
      "version": "2026.09",
      "data": [
        {
          "type": "dataset",
          "classification": "CONFIDENTIAL",
          "recordCount": 250000
        }
      ]
    }
  ]
}
```

The `hashes` array is what ISO/IEC 42001 Annex A.4 requires — a cryptographic fingerprint of the
model weights that proves the model in production matches the one that passed evaluation.

---

## Build provenance with Docker BuildKit

BuildKit can automatically generate SBOM and SLSA provenance attestations during a Docker build.
Here is the command:

```bash
# Build with SBOM and maximum SLSA provenance
docker buildx build \
  --platform linux/amd64 \
  --sbom=true \
  --provenance=mode=max \
  --push \
  -t ghcr.io/manuelbomi/my-ai-service:v1.0.0 .
```

**What is SLSA provenance?**  
SLSA (Supply chain Levels for Software Artifacts) is a framework for build integrity. A Level 2
provenance attestation records:
- Which source commit was used (`git` SHA)
- Which builder ran the build (GitHub Actions runner)
- Build timestamps and parameters

An attacker who wants to swap your model weights would need to also forge this provenance record,
which is signed by GitHub's OIDC identity and cannot be forged.

---

## CI/CD pipeline explained

```mermaid
sequenceDiagram
    participant Dev as Developer
    participant GHA as GitHub Actions
    participant Docker as Docker BuildKit
    participant Syft as Syft Scanner
    participant Cosign as Cosign
    participant Registry as Container Registry

    Dev->>GHA: git push
    GHA->>Docker: buildx build --sbom=true --provenance=mode=max
    Docker-->>GHA: image digest + SPDX SBOM
    GHA->>Syft: syft image → CycloneDX SBOM
    GHA->>GHA: Python ML-BOM generator
    GHA->>GHA: cyclonedx merge (code + ML-BOM)
    GHA->>GHA: cyclonedx validate
    GHA->>GHA: grype vulnerability scan
    GHA->>Cosign: sign image digest
    GHA->>Cosign: attach CycloneDX BOM as attestation
    Cosign->>Registry: push signed image + attestations
    GHA->>GHA: archive BOM to build artifacts
```

---

## Vulnerability scanning

The combined BOM is fed into **Grype** for vulnerability scanning. Grype checks every package
in the BOM against the NVD (National Vulnerability Database) and returns any CVEs.

```bash
# Scan an existing BOM file (no need to pull the container)
grype sbom:combined-aibom.cdx.json --fail-on high
# --fail-on high means: exit code 1 if any HIGH or CRITICAL CVEs are found
```

This satisfies:
- ISO/IEC 42001 Annex A.10 — Third-party supplier governance
- OWASP LLM05 — Supply chain vulnerability management

---


### Thank you for reading

#### Please consider giving a star if you find the repo useful. Thank you.

---

### **AUTHOR'S BACKGROUND**
### Author's Name:  Emmanuel Oyekanlu
```
Skillset:   I have experience spanning several years in data science, enterprise AI architecture and solutions, developing scalable enterprise data pipelines,
enterprise solution architecture, architecting enterprise systems data and AI applications,
software and AI solution design and deployments, data engineering, industrial intelligent vision systems, high performance computing (GPU, CUDA), machine learning,
NLP, Agentic-AI and LLM applications as well as deploying scalable solutions (apps) on-prem and in the cloud.

I can be reached through: manuelbomi@yahoo.com

Website: https://www.emmanueloyekanlu.com/
Publications:  https://scholar.google.com/citations?user=S-jTMfkAAAAJ&hl=en
LinkedIn:  https://www.linkedin.com/in/emmanuel-oyekanlu-6ba98616
Github:  https://github.com/manuelbomi

```
[![Icons](https://skillicons.dev/icons?i=aws,azure,gcp,scala,mongodb,redis,cassandra,kafka,anaconda,matlab,nodejs,django,py,c,anaconda,git,github,mysql,docker,kubernetes&theme=dark)](https://skillicons.dev)






## License

MIT © Emmanuel Oyekanlu. See [LICENSE](LICENSE).
