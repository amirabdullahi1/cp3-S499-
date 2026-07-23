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

# Install dependencies (editable so the package is importable in-place)
RUN pip install --no-cache-dir -e "."

# Copy the rest of the application code
COPY backend/ backend/

# Create output dirs the chaos engine expects at project_root level
RUN mkdir -p docs/sprint-1/data-simulation && \
    touch docs/sprint-1/data-simulation/ioc_documentation.json

EXPOSE 8000

CMD ["uvicorn", "backend.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
