# ─────────────────────────────────────────────────────────────────────────────
# Dockerfile — optimised for BuildKit SBOM and provenance attestation
# ─────────────────────────────────────────────────────────────────────────────
#
# BUILD WITH:
#   docker buildx build \
#     --sbom=true \
#     --provenance=mode=max \
#     --push \
#     -t ghcr.io/manuelbomi/ai-sbom-demo:latest .
#
# WHY MULTI-STAGE:
#   Stage 1 (builder): install build tools and compile dependencies
#   Stage 2 (runtime): copy only what's needed into a slim final image
#   This reduces the attack surface (fewer packages = fewer CVEs in the SBOM).

# ── Stage 1: Build ────────────────────────────────────────────────────────────
FROM python:3.11-slim AS builder

WORKDIR /build

# Install build dependencies in one layer to minimise image layers
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python dependencies into a prefix directory.
# Installing to /install means Stage 2 can copy just this directory.
COPY requirements.txt .
RUN pip install --prefix=/install --no-cache-dir -r requirements.txt


# ── Stage 2: Runtime ──────────────────────────────────────────────────────────
FROM python:3.11-slim AS runtime

# Non-root user for security best practice
# Running as root inside a container is a container escape risk.
RUN groupadd -r aiuser && useradd -r -g aiuser aiuser

WORKDIR /app

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# Copy application source
COPY src/ ./src/

# Switch to non-root user
USER aiuser

# This is what the container runs by default
# Override with: docker run <image> python -m src.sbom.ml_bom_generator
ENTRYPOINT ["python"]
CMD ["-m", "src.sbom.ml_bom_generator"]
