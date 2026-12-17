"""
Unit tests for the ML-BOM generator.

HOW TO RUN:
    pytest tests/test_sbom_generation.py -v

WHAT WE TEST:
  1. MLBomGenerator produces valid CycloneDX structure
  2. Dataset components appear in the output
  3. Model card fields are written correctly
  4. SHA-256 hashing works for real files
  5. The save() method writes valid JSON
"""

import json
import os
import tempfile
import pytest

from src.sbom.ml_bom_generator import MLBomGenerator, MLBom


class TestMLBomGenerator:

    def test_basic_bom_builds_without_error(self):
        """Generator should produce a BOM with no errors for minimal input."""
        gen = MLBomGenerator("test-model", "1.0.0", "classification")
        bom = gen.build()
        assert isinstance(bom, MLBom)

    def test_bom_has_cyclonedx_format(self):
        """The bomFormat field must equal 'CycloneDX' (spec requirement)."""
        gen = MLBomGenerator("my-model", "2.0.0", "summarization")
        bom = gen.build()
        data = bom.to_cyclonedx_dict()
        assert data["bomFormat"] == "CycloneDX"
        assert data["specVersion"] == "1.6"

    def test_bom_has_serial_number(self):
        """Every BOM must have a unique serial number (UUID URN format)."""
        gen = MLBomGenerator("model-a", "1.0.0", "classification")
        bom = gen.build()
        data = bom.to_cyclonedx_dict()
        assert data["serialNumber"].startswith("urn:uuid:")

    def test_model_component_present(self):
        """The model component should appear in the components list."""
        gen = MLBomGenerator("intent-clf", "3.1.0", "classification")
        bom = gen.build()
        data = bom.to_cyclonedx_dict()
        model_comps = [c for c in data["components"] if c["type"] == "machine-learning-model"]
        assert len(model_comps) == 1
        assert model_comps[0]["name"] == "intent-clf"
        assert model_comps[0]["version"] == "3.1.0"

    def test_dataset_component_added(self):
        """Datasets added via add_dataset should appear in the BOM."""
        gen = MLBomGenerator("model-x", "1.0.0", "classification")
        gen.add_dataset(
            name="training-corpus",
            version="2026.09",
            classification="INTERNAL",
            record_count=10000,
        )
        bom = gen.build()
        data = bom.to_cyclonedx_dict()
        data_comps = [c for c in data["components"] if c["type"] == "data"]
        assert len(data_comps) == 1
        assert data_comps[0]["name"] == "training-corpus"

    def test_multiple_datasets(self):
        """Multiple datasets (train + val) should all appear."""
        gen = MLBomGenerator("my-model", "1.0.0", "generation")
        gen.add_dataset("train-data", "2026.01", "CONFIDENTIAL", 100000, dataset_type="dataset")
        gen.add_dataset("val-data", "2026.01", "CONFIDENTIAL", 10000, dataset_type="dataset")
        bom = gen.build()
        data = bom.to_cyclonedx_dict()
        data_comps = [c for c in data["components"] if c["type"] == "data"]
        assert len(data_comps) == 2

    def test_model_card_out_of_scope_written(self):
        """out_of_scope_uses from set_model_card should appear in modelCard."""
        gen = MLBomGenerator("model-y", "1.0.0", "classification")
        gen.set_model_card(
            intended_use_cases=["Customer support"],
            out_of_scope_uses=["Medical diagnosis", "Legal advice"],
        )
        bom = gen.build()
        data = bom.to_cyclonedx_dict()
        model = next(c for c in data["components"] if c["type"] == "machine-learning-model")
        oos = model["modelCard"]["considerations"]["outOfScopeUses"]
        assert "Medical diagnosis" in oos

    def test_evaluation_metrics_written(self):
        """Accuracy and F1 metrics should appear in quantitativeAnalysis."""
        gen = MLBomGenerator("model-z", "1.0.0", "classification")
        gen.set_model_card(
            intended_use_cases=["Internal use"],
            out_of_scope_uses=[],
            evaluation_metrics={"accuracy": 0.95, "f1": 0.93},
        )
        bom = gen.build()
        data = bom.to_cyclonedx_dict()
        model = next(c for c in data["components"] if c["type"] == "machine-learning-model")
        metrics = model["modelCard"]["quantitativeAnalysis"]["performanceMetrics"]
        metric_types = [m["type"] for m in metrics]
        assert "accuracy" in metric_types
        assert "f1" in metric_types

    def test_hashing_missing_file_does_not_crash(self):
        """
        If the weights file does not exist, the generator should log a warning
        and continue — not crash. This matters in CI where weights may be absent.
        """
        gen = MLBomGenerator("model-w", "1.0.0", "classification")
        gen.add_model_weights("/nonexistent/path/weights.bin")   # Does not exist
        bom = gen.build()   # Should not raise
        data = bom.to_cyclonedx_dict()
        model = next(c for c in data["components"] if c["type"] == "machine-learning-model")
        assert model["hashes"][0]["content"] == "FILE_NOT_FOUND"

    def test_hashing_real_file(self, tmp_path):
        """SHA-256 of a real file should be a 64-character hex string."""
        # Create a temporary fake weights file
        weights_file = tmp_path / "weights.bin"
        weights_file.write_bytes(b"\x00" * 1024)  # 1 KB of zeros

        gen = MLBomGenerator("real-model", "1.0.0", "classification")
        gen.add_model_weights(str(weights_file))
        bom = gen.build()
        data = bom.to_cyclonedx_dict()
        model = next(c for c in data["components"] if c["type"] == "machine-learning-model")
        sha256 = model["hashes"][0]["content"]
        assert len(sha256) == 64   # SHA-256 produces a 64-char hex string
        assert sha256 != "FILE_NOT_FOUND"

    def test_save_writes_valid_json(self, tmp_path):
        """save() should write a file that is valid JSON."""
        output_file = str(tmp_path / "ml-bom.cdx.json")
        gen = MLBomGenerator("saved-model", "1.0.0", "classification")
        gen.add_dataset("train", "2026.09", "INTERNAL", 5000)
        bom = gen.build()
        bom.save(output_file)

        assert os.path.exists(output_file)
        with open(output_file) as fh:
            parsed = json.load(fh)
        assert parsed["bomFormat"] == "CycloneDX"
