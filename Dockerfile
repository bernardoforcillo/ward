# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS builder

# Mount sources read-only and keep dependencies out of the image layers.
RUN --mount=type=bind,target=/src \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build \
    cargo build --manifest-path /src/Cargo.toml --target-dir /build --release --locked -p ward \
    && strip -o /ward /build/release/ward

FROM debian:bookworm-slim AS base

# Both stages use Bookworm. Reuse its CA bundle without an extra apt mirror request.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN useradd --create-home --shell /usr/sbin/nologin ward

COPY --from=builder /ward /usr/local/bin/ward
COPY scripts/action-entrypoint.sh /usr/local/bin/ward-action-entrypoint.sh
COPY license.md /usr/share/doc/ward/license.md
COPY readme.md /usr/share/doc/ward/readme.md

RUN chmod +x /usr/local/bin/ward /usr/local/bin/ward-action-entrypoint.sh

LABEL org.opencontainers.image.title="Ward" \
      org.opencontainers.image.description="Open-source SBOM generator (CycloneDX, SPDX) and dependency vulnerability scanner (OSV, CISA KEV, EUVD) for EU CRA security workflows." \
      org.opencontainers.image.source="https://github.com/bernardoforcillo/ward" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

ENV WARD_HOME=/tmp/.ward

ENTRYPOINT ["ward"]
CMD ["--help"]

# Image of the GitHub Action (published as `<version>-action`). GitHub requires Docker actions to
# run as root: the workspace is owned by the runner's user, so any other user cannot write to it.
FROM base AS action

# Cloud Build runs this image as a build step with its service account identity.
FROM base AS gcs-smoke

RUN apt-get update \
    && apt-get install -y --no-install-recommends jq \
    && rm -rf /var/lib/apt/lists/*

COPY examples/gcb/check-storage.sh /usr/local/share/ward/check-storage.sh
WORKDIR /workspace
USER ward
ENTRYPOINT ["/bin/bash", "/usr/local/share/ward/check-storage.sh"]
CMD []

# Default target: the image for direct `docker run`, without root.
FROM base AS runtime

USER ward
