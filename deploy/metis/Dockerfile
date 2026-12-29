FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ARG METIS_GIT_URL=https://github.com/arm/metis.git
# Pinned upstream release tag; override with METIS_REF for another reviewed tag/commit.
ARG METIS_REF=metis-v2.2.0

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ORBITSCALE_METIS_REPO_ROOT=/var/lib/orbitscale/metis/repos \
    ORBITSCALE_METIS_WORKSPACE_ROOT=/var/lib/orbitscale/metis/workspaces \
    ORBITSCALE_METIS_BACKEND=chroma \
    ORBITSCALE_METIS_MODEL=gpt-4o-mini \
    ORBITSCALE_METIS_BASE_URL=https://api.openai.com/v1 \
    ORBITSCALE_METIS_EMBEDDING_MODEL=text-embedding-3-large \
    ORBITSCALE_METIS_CHECKPOINTS=true \
    ORBITSCALE_METIS_TIMEOUT=0

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git build-essential \
 && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch "${METIS_REF}" "${METIS_GIT_URL}" /opt/metis-src \
 && python -m venv /opt/metis/venv \
 && /opt/metis/venv/bin/pip install --upgrade pip setuptools wheel \
 && /opt/metis/venv/bin/pip install '/opt/metis-src[postgres,qdrant]' \
 && ln -s /opt/metis/venv/bin/metis /usr/local/bin/metis \
 && metis --version

RUN useradd --system --uid 10001 --create-home orbitscale \
 && mkdir -p /var/lib/orbitscale/metis/repos \
             /var/lib/orbitscale/metis/workspaces \
             /var/lib/orbitscale/metis/chroma \
 && chown -R orbitscale:orbitscale /var/lib/orbitscale/metis

USER orbitscale
WORKDIR /var/lib/orbitscale/metis

VOLUME ["/var/lib/orbitscale/metis/repos", "/var/lib/orbitscale/metis/workspaces", "/var/lib/orbitscale/metis/chroma"]
# Keep the image entrypoint empty so the Orbitscale server can invoke
# ORBITSCALE_METIS_CONTAINER_BINARY (default: metis) with its own args.
CMD ["metis", "--version"]
