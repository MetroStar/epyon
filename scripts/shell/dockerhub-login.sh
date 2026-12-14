#!/bin/bash
# Logs the container's Docker client in to Docker Hub so scan-tool image pulls use
# an authenticated rate limit (200 pulls/6h instead of 100 anonymous). Reads
# DOCKERHUB_USERNAME and DOCKERHUB_TOKEN (a Docker Hub access token, not your
# password) from the environment. Idle when either is unset. Never fails, and
# never prints the token.
set -uo pipefail

if [[ -z "${DOCKERHUB_USERNAME:-}" || -z "${DOCKERHUB_TOKEN:-}" ]]; then
    exit 0
fi

if ! command -v docker &>/dev/null; then
    echo "⚠️  DOCKERHUB_TOKEN is set but the docker CLI is not installed; skipping Docker Hub login."
    exit 0
fi

if printf '%s' "$DOCKERHUB_TOKEN" | docker login --username "$DOCKERHUB_USERNAME" --password-stdin >/dev/null 2>&1; then
    echo "✅ Authenticated to Docker Hub as $DOCKERHUB_USERNAME"
else
    echo "⚠️  Docker Hub login failed for $DOCKERHUB_USERNAME — continuing with anonymous pulls."
fi
exit 0
