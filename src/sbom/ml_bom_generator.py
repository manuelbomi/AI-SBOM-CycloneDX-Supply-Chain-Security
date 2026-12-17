"""
ML-BOM Generator — creates CycloneDX 1.6 AI Bills of Materials.

WHAT IT DOES:
  Generates the AI-specific part of a Software Bill of Materials (SBOM) —
  the parts that standard tools like Syft CANNOT see:
    - Model weights (file hash + provenance)
    - Training and validation datasets
    - Fine-tuning parameters
    - Model card metadata (intended use, out-of-scope uses, bias evaluation)

WHY THIS MATTERS:
  Standard SBOM tools scan your Python packages and OS libraries.
  They cannot see your model's weights file or your training data.
  This module fills that gap.

  ISO/IEC 42001 Annex A.4.2  — Document AI resources
  ISO/IEC 42001 Annex A.6.2.7 — Maintain AI system technical documentation
  OWASP LLM05               — Supply chain security for AI components

HOW TO USE:
  from src.sbom.ml_bom_generator import MLBomGenerator

  gen = MLBomGenerator(
      model_name="my-classifier",
      model_version="1.0.0",
      model_type="classification",
  )
  gen.add_model_weights("/models/weights.bin")
  gen.add_dataset("training-data", "2026.09", "CONFIDENTIAL", 50000)
  bom = gen.build()
  bom.save("ml-bom.cdx.json")
"""

import hashlib
import json
import uuid
import os
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any


logger = logging.getLogger(__name__)


# ─── Data classes ─────────────────────────────────────────────────────────────

@dataclass
class ComponentHash:
    """
    A cryptographic hash of a file.
    CycloneDX uses these to prove a component was not tampered with.
    """
    algorithm: str    # e.g. "SHA-256"
    value: str        # the hex digest


@dataclass
class DatasetComponent:
    """
    Represents a training or validation dataset.
    Maps to CycloneDX component type = "data".
    """
    bom_ref: str
    name: str
    version: str
    classification: str         # e.g. "CONFIDENTIAL", "PUBLIC"
    dataset_type: str = "dataset"      # training | validation | test
    record_count: Optional[int] = None
    source_url: Optional[str] = None
    license: Optional[str] = None
    description: str = ""


@dataclass
class ModelCard:
    """
    Documents the model's intended use and known limitations.
    Required by ISO/IEC 42001 Annex A.6.2.7.

    Think of this as a "data sheet" for the model — what it's good at,
    what it should never be used for, and what biases might exist.
    """
    task: str                         # e.g. "classification", "summarization"
    architecture_family: str          # e.g. "transformer", "cnn", "mlp"
    intended_use_cases: List[str]
    out_of_scope_uses: List[str]
    training_dataset_refs: List[str]  # bom-ref values of dataset components
    evaluation_metrics: Dict[str, float] = field(default_factory=dict)
    ethical_considerations: List[str] = field(default_factory=list)
    known_limitations: List[str] = field(default_factory=list)
    bias_evaluation_performed: bool = False
    bias_evaluation_summary: str = ""


@dataclass
class ModelComponent:
    """
    Represents the ML model itself.
    Maps to CycloneDX component type = "machine-learning-model".
    """
    bom_ref: str
    name: str
    version: str
    model_card: ModelCard
    supplier: str = "Internal"
    license: str = "proprietary"
    hashes: List[ComponentHash] = field(default_factory=list)
    base_model: Optional[str] = None      # e.g. "bert-base-uncased"
    fine_tuned: bool = False
    purl: Optional[str] = None            # Package URL (e.g. pkg:huggingface/...)


@dataclass
class MLBom:
    """
    The full ML Bill of Materials.
    Contains both the model component(s) and the dataset component(s).
    """
    serial_number: str
    version: int
    generated_at: str
    service_name: str
    service_version: str
    models: List[ModelComponent]
    datasets: List[DatasetComponent]

    def to_cyclonedx_dict(self) -> Dict[str, Any]:
        """
        Convert to the CycloneDX 1.6 JSON structure.
        This is what you save to ml-bom.cdx.json and attach to your release.
        """
        components = []

        # ── Model components ──────────────────────────────────────────────
        for m in self.models:
            mc = m.model_card
            comp = {
                "type": "machine-learning-model",
                "bom-ref": m.bom_ref,
                "name": m.name,
                "version": m.version,
                "supplier": {"name": m.supplier},
                "licenses": [{"license": {"name": m.license}}],
                "hashes": [{"alg": h.algorithm, "content": h.value} for h in m.hashes],
                "modelCard": {
                    "modelParameters": {
                        "task": mc.task,
                        "architectureFamily": mc.architecture_family,
                        "datasets": [{"ref": ref} for ref in mc.training_dataset_refs],
                    },
                    "quantitativeAnalysis": {
                        "performanceMetrics": [
                            {"type": k, "value": str(v)}
                            for k, v in mc.evaluation_metrics.items()
                        ]
                    },
                    "considerations": {
                        "users": mc.intended_use_cases,
                        "outOfScopeUses": mc.out_of_scope_uses,
                        "technicalLimitations": mc.known_limitations,
                        "ethicalConsiderations": mc.ethical_considerations,
                    },
                },
            }
            if m.base_model:
                comp["properties"] = [{"name": "base-model", "value": m.base_model}]
            if m.purl:
                comp["purl"] = m.purl
            components.append(comp)

        # ── Dataset components ────────────────────────────────────────────
        for d in self.datasets:
            comp = {
                "type": "data",
                "bom-ref": d.bom_ref,
                "name": d.name,
                "version": d.version,
                "data": [
                    {
                        "type": d.dataset_type,
                        "classification": d.classification,
                        "recordCount": d.record_count,
                        "description": d.description,
                    }
                ],
            }
            if d.source_url:
                comp["externalReferences"] = [{"type": "source", "url": d.source_url}]
            if d.license:
                comp["licenses"] = [{"license": {"name": d.license}}]
            components.append(comp)

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": self.serial_number,
            "version": self.version,
            "metadata": {
                "timestamp": self.generated_at,
                "component": {
                    "type": "application",
                    "name": self.service_name,
                    "version": self.service_version,
                },
            },
            "components": components,
        }

    def save(self, output_path: str) -> None:
        """
        Write the ML-BOM to a JSON file.
        The file can then be:
          1. Merged with a code SBOM using `cyclonedx merge`
          2. Attached to a container image as a Cosign attestation
          3. Uploaded to OWASP Dependency-Track for continuous monitoring
        """
        data = self.to_cyclonedx_dict()
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        logger.info("ML-BOM saved to %s (%d components)", output_path, len(data["components"]))


# ─── Builder class ────────────────────────────────────────────────────────────

class MLBomGenerator:
    """
    Fluent builder for ML-BOMs.

    Usage pattern (builder / method-chaining style):
        gen = MLBomGenerator("my-model", "1.0.0", "classification")
        gen.add_model_weights("/models/weights.bin")
        gen.add_dataset("train-corpus", "2026.09", "INTERNAL", 100_000)
        gen.set_model_card(
            intended_use_cases=["Customer support triage"],
            out_of_scope_uses=["Medical diagnosis"],
        )
        bom = gen.build()
        bom.save("ml-bom.cdx.json")
    """

    def __init__(
        self,
        model_name: str,
        model_version: str,
        model_type: str,
        service_name: str = "",
        service_version: str = "1.0.0",
        base_model: Optional[str] = None,
        supplier: str = "Internal",
    ):
        self.model_name = model_name
        self.model_version = model_version
        self.model_type = model_type
        self.service_name = service_name or model_name
        self.service_version = service_version
        self.base_model = base_model
        self.supplier = supplier

        self._hashes: List[ComponentHash] = []
        self._datasets: List[DatasetComponent] = []
        self._model_card_kwargs: Dict = {}
        self._purl: Optional[str] = None

    def add_model_weights(self, file_path: str) -> "MLBomGenerator":
        """
        Hash the model weights file and record the SHA-256.
        Call this for every weights file in your model (some models have multiple shards).

        WHY: The hash lets auditors verify that the production model weights
        match what was tested and approved. Without this, there is no proof
        of model integrity.
        """
        if not os.path.exists(file_path):
            # In CI the weights file may be referenced by path before it exists.
            # We log a warning but do not crash.
            logger.warning("Weights file not found: %s — hash will be placeholder", file_path)
            self._hashes.append(ComponentHash(algorithm="SHA-256", value="FILE_NOT_FOUND"))
            return self

        sha256 = hashlib.sha256()
        with open(file_path, "rb") as fh:
            # Read in 1 MB chunks to handle very large model files without OOM
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                sha256.update(chunk)
        digest = sha256.hexdigest()
        self._hashes.append(ComponentHash(algorithm="SHA-256", value=digest))
        logger.info("Hashed model weights: %s → %s", file_path, digest[:16] + "...")
        return self

    def add_dataset(
        self,
        name: str,
        version: str,
        classification: str,
        record_count: int,
        dataset_type: str = "dataset",
        source_url: Optional[str] = None,
        license: Optional[str] = None,
        description: str = "",
    ) -> "MLBomGenerator":
        """
        Add a training or evaluation dataset to the BOM.
        Call this once per dataset used (training, validation, test).
        """
        bom_ref = f"dataset-{name.lower().replace(' ', '-')}-{version}"
        ds = DatasetComponent(
            bom_ref=bom_ref,
            name=name,
            version=version,
            classification=classification,
            dataset_type=dataset_type,
            record_count=record_count,
            source_url=source_url,
            license=license,
            description=description,
        )
        self._datasets.append(ds)
        logger.debug("Dataset added: %s v%s (%d records)", name, version, record_count)
        return self

    def set_model_card(
        self,
        intended_use_cases: List[str],
        out_of_scope_uses: List[str],
        evaluation_metrics: Optional[Dict[str, float]] = None,
        ethical_considerations: Optional[List[str]] = None,
        known_limitations: Optional[List[str]] = None,
        bias_evaluation_performed: bool = False,
        bias_evaluation_summary: str = "",
    ) -> "MLBomGenerator":
        """
        Set the model card metadata.
        Required by ISO/IEC 42001 for AI system documentation.
        """
        self._model_card_kwargs = {
            "intended_use_cases": intended_use_cases,
            "out_of_scope_uses": out_of_scope_uses,
            "evaluation_metrics": evaluation_metrics or {},
            "ethical_considerations": ethical_considerations or [],
            "known_limitations": known_limitations or [],
            "bias_evaluation_performed": bias_evaluation_performed,
            "bias_evaluation_summary": bias_evaluation_summary,
        }
        return self

    def build(self) -> MLBom:
        """
        Build and return the MLBom object.
        Call this once after all add_* and set_* calls.
        """
        dataset_refs = [d.bom_ref for d in self._datasets]
        model_card = ModelCard(
            task=self.model_type,
            architecture_family="transformer",   # Override if needed
            training_dataset_refs=dataset_refs,
            **self._model_card_kwargs,
        )
        model = ModelComponent(
            bom_ref=f"model-{self.model_name.lower().replace(' ', '-')}-{self.model_version}",
            name=self.model_name,
            version=self.model_version,
            model_card=model_card,
            supplier=self.supplier,
            hashes=self._hashes,
            base_model=self.base_model,
            purl=self._purl,
        )
        bom = MLBom(
            serial_number=f"urn:uuid:{uuid.uuid4()}",
            version=1,
            generated_at=datetime.now(timezone.utc).isoformat(),
            service_name=self.service_name,
            service_version=self.service_version,
            models=[model],
            datasets=self._datasets,
        )
        logger.info(
            "ML-BOM built | model=%s v%s | datasets=%d | hashes=%d",
            self.model_name, self.model_version, len(self._datasets), len(self._hashes),
        )
        return bom
