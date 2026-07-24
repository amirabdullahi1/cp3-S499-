# ACIRO Backend — rootless Podman on Jetson (CPU or GPU)
# Build:  podman build -t aciro-backend -f Containerfile .
# Run:    podman run -d --name aciro -p 8000:8000 aciro-backend

FROM python:3.11-slim

WORKDIR /app

# Install build deps for any compiled wheels, then clean up
RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc && \
    rm -rf /var/lib/apt/lists/*

# Copy everything needed for pip install
COPY pyproject.toml .
COPY backend/__init__.py backend/__init__.py

# Install dependencies (editable so the package is importable in-place).
# PIP_EXTRAS selects optional extras from pyproject.toml, e.g.
# --build-arg PIP_EXTRAS=rag,embeddings — empty means base deps only.
# PIP_EXTRA_INDEX_URL can point at the PyTorch CPU wheel index so the
# embeddings extra doesn't drag in ~4 GB of CUDA libraries.
ARG PIP_EXTRAS=
ARG PIP_EXTRA_INDEX_URL=
RUN pip install --no-cache-dir ${PIP_EXTRA_INDEX_URL:+--extra-index-url $PIP_EXTRA_INDEX_URL} -e ".${PIP_EXTRAS:+[$PIP_EXTRAS]}"

# Copy the rest of the application code
COPY backend/ backend/

# Create output dirs the chaos engine expects at project_root level
RUN mkdir -p docs/sprint-1/data-simulation && \
    touch docs/sprint-1/data-simulation/ioc_documentation.json

EXPOSE 8000

CMD ["uvicorn", "backend.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
