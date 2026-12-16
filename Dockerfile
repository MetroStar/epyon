# Epyon Web UI — FastAPI backend + static SPA
#
# This image serves the dashboard/API only. Security scan layers still run as
# their own containers via the host's Docker/Podman engine, so the Docker CLI
# is installed here and the host's container socket must be bind-mounted at
# runtime (see docker-compose.yml). Git is required for scan scripts that
# clone target repositories. The Helm CLI is installed directly (Layer 14 —
# Helm Chart Build — shells out to `helm` itself rather than running it in
# its own container, unlike most other scan layers). `jq` is required by
# nearly every scan script's own result-summary/count logic (SBOM, Checkov,
# Trivy, Grype, Anchore, etc. all pipe their JSON output through `jq` to
# report a finding/artifact count); those call sites follow a
# `jq ... || echo "0"` fallback pattern that was written assuming `jq`
# exists, so without it installed here every one of those tools *appears* to
# find zero results even when its underlying scan produced real findings.
FROM golang:1.27.5-alpine AS cli-builder

ENV CGO_ENABLED=0 GOFLAGS=-mod=mod GOMAXPROCS=2
RUN apk add --no-cache git

ARG BUILDX_VERSION=0.38.2
ARG HELM_VERSION=3.22.1
WORKDIR /src/buildx
# Buildx uses the obsolete daemon module only for this frozen naming utility.
# Keep that utility and its license, not the unrelated daemon dependency.
RUN git clone --depth=1 --branch "v${BUILDX_VERSION}" https://github.com/docker/buildx.git . \
    && mkdir -p internal/namesgenerator \
    && cp vendor/github.com/docker/docker/pkg/namesgenerator/names-generator.go internal/namesgenerator/ \
    && cp vendor/github.com/docker/docker/LICENSE internal/namesgenerator/LICENSE \
    && sed -i 's|github.com/docker/docker/pkg/namesgenerator|github.com/docker/buildx/internal/namesgenerator|' store/util.go \
    && go mod edit -droprequire=github.com/docker/docker \
    && go get golang.org/x/net@v0.65.0 golang.org/x/crypto@v0.62.0 github.com/moby/go-archive@v0.3.0 \
        go.opentelemetry.io/otel/sdk@v1.47.0 go.opentelemetry.io/otel/trace@v1.47.0 \
    && go mod tidy \
    && go list -m all > /tmp/buildx-modules \
    && ! grep -q '^github.com/docker/docker ' /tmp/buildx-modules \
    && go test -p 2 ./store ./internal/namesgenerator \
    && go build -p 2 -trimpath -ldflags "-s -w -X github.com/docker/buildx/version.Version=v${BUILDX_VERSION}-epyon" \
        -o /out/docker-buildx ./cmd/buildx

WORKDIR /src/helm
RUN git clone --depth=1 --branch "v${HELM_VERSION}" https://github.com/helm/helm.git . \
    && go get golang.org/x/net@v0.65.0 golang.org/x/crypto@v0.62.0 \
    && go build -p 2 -trimpath -ldflags "-s -w -X helm.sh/helm/v3/internal/version.version=v${HELM_VERSION}-epyon" \
        -o /out/helm ./cmd/helm

FROM cgr.dev/chainguard/wolfi-base:latest

# Wolfi's nodejs-24 apk is stuck at 24.22.3-r2 (CVE-2026-143941/143942/143943/143948 fixed in
# 24.24.0), so install the official Node release and verify its SHA-256. Drop this and go back to the
# nodejs-24 apk once Wolfi ships >= 24.24.0.
ARG TARGETARCH
ARG NODE_VERSION=24.24.0
ARG NODE_SHA256_AMD64=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
ARG NODE_SHA256_ARM64=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31
ARG NPM_VERSION=12.2.3
# npm bundles glob 13.0.6 / minimatch 10.2.5 / tar 7.5.22, which carry GHSA-3g3m-2fjr-6pw4, GHSA-g3hv-75wg-m249 and tar advisories fixed in 8.0.2.
# Overlay patched releases until npm ships them.
ARG NPM_GLOB_VERSION=14.0.6
ARG NPM_MINIMATCH_VERSION=11.0.10
ARG NPM_TAR_VERSION=8.0.2

RUN apk upgrade --no-cache \
    && apk add --no-cache bash coreutils findutils grep sed gnutar gzip unzip \
        git curl ca-certificates jq xz python-3.12 py3.12-pip docker-cli \
    && case "${TARGETARCH:-$(uname -m)}" in \
        amd64|x86_64) NODE_ARCH=x64; NODE_SHA256="${NODE_SHA256_AMD64}" ;; \
        arm64|aarch64) NODE_ARCH=arm64; NODE_SHA256="${NODE_SHA256_ARM64}" ;; \
        *) echo "unsupported arch" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" -o /tmp/node.tar.xz \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz --strip-components=1 -C /usr/local --exclude='*/CHANGELOG.md' --exclude='*/LICENSE' --exclude='*/README.md' --exclude='*/lib/node_modules' --exclude='*/share' --exclude='*/bin/npm' --exclude='*/bin/npx' --exclude='*/bin/corepack' \
    && rm /tmp/node.tar.xz \
    && mkdir -p /usr/local/lib/node_modules/npm /usr/local/bin \
    && curl -fsSL "https://registry.npmjs.org/npm/-/npm-${NPM_VERSION}.tgz" -o /tmp/npm.tgz \
    && tar -xzf /tmp/npm.tgz --strip-components=1 -C /usr/local/lib/node_modules/npm \
    && rm /tmp/npm.tgz \
    && mkdir /tmp/npm-overlay && cd /tmp/npm-overlay && echo '{}' > package.json \
    && node /usr/local/lib/node_modules/npm/bin/npm-cli.js install --no-audit --no-fund --ignore-scripts --omit=dev \
        "glob@${NPM_GLOB_VERSION}" "minimatch@${NPM_MINIMATCH_VERSION}" "tar@${NPM_TAR_VERSION}" \
    && cp -r node_modules/. /usr/local/lib/node_modules/npm/node_modules/ \
    && cd / && rm -rf /tmp/npm-overlay \
    && test "$(node -p "require('/usr/local/lib/node_modules/npm/node_modules/glob/package.json').version")" = "${NPM_GLOB_VERSION}" \
    && test "$(node -p "require('/usr/local/lib/node_modules/npm/node_modules/minimatch/package.json').version")" = "${NPM_MINIMATCH_VERSION}" \
    && test "$(node -p "require('/usr/local/lib/node_modules/npm/node_modules/tar/package.json').version")" = "${NPM_TAR_VERSION}" \
    && ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version && npm --version && npx --version \
    && python3 -m venv --system-site-packages --without-pip /opt/venv

ENV PATH="/opt/venv/bin:${PATH}"
COPY --from=cli-builder /out/helm /usr/local/bin/helm
COPY --from=cli-builder /out/docker-buildx /usr/local/lib/docker/cli-plugins/docker-buildx
COPY --from=cli-builder /src/buildx/internal/namesgenerator/LICENSE /usr/share/licenses/buildx-namesgenerator/LICENSE
RUN docker --version && docker buildx version && helm version --short

WORKDIR /app

# Install Python dependencies first for better layer caching
COPY web/api/requirements.txt /app/web/api/requirements.txt
# Resolve the native scanners together with the API so their dependency pins
# cannot silently leave the web environment inconsistent.
# semgrep hard-pins mcp==1.29.0 and opentelemetry ~=1.37, which carry published advisories
# (mcp < 1.30.0; opentelemetry-api < 1.45.2) and wcmatch~=8.3 (GHSA-53pm-wgxf-c6qf, fixed in 11.2).
# Install patched releases over the pins (verified working with semgrep 1.186, including
# .semgrepignore matching) and accept only those known semgrep pin complaints from pip check.
RUN python3 -m pip install --no-cache-dir -r /app/web/api/requirements.txt "filelock>=4.2.1" pip-audit safety semgrep awscli \
    && python3 -m pip install --no-cache-dir "mcp>=1.30.0,<2" "opentelemetry-api>=1.45.2" \
        "wcmatch>=11.2" \
        "opentelemetry-sdk>=1.45.2" "opentelemetry-exporter-otlp-proto-http>=1.45.2" \
        opentelemetry-instrumentation-requests opentelemetry-instrumentation-threading \
    && semgrep --version \
    && ! python3 -m pip check | grep -v -e '^semgrep .* has requirement \(mcp\|wcmatch\|opentelemetry-[a-z-]*\)[=~<>]' -e '^No broken requirements'

# Copy the full repository so scan scripts, configuration, and VERSION are
# available to the API at runtime (see EPYON_ROOT resolution in main.py).
COPY . /app

# Immutable, build-time copy of the shipped STIG source files. docker-compose.yml
# bind-mounts ./configuration over /app/configuration to persist STIG scan state
# and any user-added STIG files across image rebuilds — but that also means an
# empty/missing host-side configuration/stigs directory silently breaks Layer 26
# (STIG Compliance Assessment). This backup lives outside /app so the bind mount
# can never shadow it; run-stig-scan.sh self-heals from it if configuration/stigs
# is empty or missing at scan time. See CHANGELOG for details.
RUN mkdir -p /opt/epyon-defaults && cp -r /app/configuration /opt/epyon-defaults/configuration

ENV HOST=0.0.0.0 \
    PORT=8057 \
    PYTHONUNBUFFERED=1

EXPOSE 8057

WORKDIR /app/web

# Runs as root deliberately: the container drives the host Docker engine through the
# mounted /var/run/docker.sock (already root-equivalent on the host, and its group id
# differs per host), reads /root/.aws for ECR login, and writes host bind mounts
# (scans/, configuration/, web/data/, tmp/) that a fixed non-root uid cannot write on
# Linux hosts. Revisit if scan layers move to a rootless engine.
# nosemgrep: dockerfile.security.missing-user.missing-user
CMD ["sh", "-c", "bash /app/scripts/shell/ecr-refresh-loop.sh & exec python3 -m uvicorn api.main:app --host ${HOST} --port ${PORT} --app-dir /app/web"]
