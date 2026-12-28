#!/usr/bin/env bats

# Unit tests for scan-directory-template.sh

SCRIPT_DIR="${BATS_TEST_DIRNAME}/../../scripts/shell"
SCRIPT_PATH="${SCRIPT_DIR}/scan-directory-template.sh"

@test "scan-directory-template.sh exists and is executable" {
    [ -f "$SCRIPT_PATH" ]
    [ -x "$SCRIPT_PATH" ]
}

@test "scan-directory-template.sh has proper shebang" {
    head -n 1 "$SCRIPT_PATH" | grep -q "^#!/bin/bash"
}

@test "scan-directory-template.sh defines init_scan_environment function" {
    grep -q "^init_scan_environment()" "$SCRIPT_PATH"
}

@test "scan-directory-template.sh defines create_result_file function" {
    grep -q "^create_result_file()" "$SCRIPT_PATH"
}

@test "scan-directory-template.sh defines count_scannable_files function" {
    grep -q "^count_scannable_files()" "$SCRIPT_PATH"
}

@test "scan-directory-template.sh defines get_file_breakdown function" {
    grep -q "^get_file_breakdown()" "$SCRIPT_PATH"
}

@test "scan-directory-template.sh defines finalize_scan_results function" {
    grep -q "^finalize_scan_results()" "$SCRIPT_PATH"
}

@test "scan-directory-template.sh can be sourced without errors" {
    run bash -c "source '$SCRIPT_PATH' && echo 'OK'"
    [ "$status" -eq 0 ]
    [[ "$output" =~ "OK" ]]
}

@test "scan-directory-template.sh count_scannable_files excludes node_modules" {
    grep -A 20 "^count_scannable_files()" "$SCRIPT_PATH" | grep -q "node_modules"
}

@test "scan-directory-template.sh count_scannable_files excludes .git" {
    grep -A 20 "^count_scannable_files()" "$SCRIPT_PATH" | grep -q "\.git"
}

@test "scan-directory-template.sh defines to_host_path function" {
    grep -q "^to_host_path()" "$SCRIPT_PATH"
}

@test "to_host_path returns the path unchanged when HOST_PROJECT_DIR is unset" {
    run bash -c "source '$SCRIPT_PATH' && unset HOST_PROJECT_DIR && to_host_path '/app/tmp/clone-123'"
    [ "$status" -eq 0 ]
    [ "$output" = "/app/tmp/clone-123" ]
}

@test "to_host_path returns non-/app paths unchanged even when HOST_PROJECT_DIR is set" {
    run bash -c "source '$SCRIPT_PATH' && HOST_PROJECT_DIR=/srv/epyon && to_host_path '/tmp/foo-1234'"
    [ "$status" -eq 0 ]
    [ "$output" = "/tmp/foo-1234" ]
}

@test "to_host_path translates an /app path to HOST_PROJECT_DIR when set" {
    run bash -c "source '$SCRIPT_PATH' && HOST_PROJECT_DIR=/srv/epyon && to_host_path '/app/tmp/clone-123'"
    [ "$status" -eq 0 ]
    [ "$output" = "/srv/epyon/tmp/clone-123" ]
}

@test "to_host_path handles a trailing slash on HOST_PROJECT_DIR without doubling it" {
    run bash -c "source '$SCRIPT_PATH' && HOST_PROJECT_DIR=/srv/epyon/ && to_host_path '/app/scans/foo_2026-01-01'"
    [ "$status" -eq 0 ]
    [ "$output" = "/srv/epyon/scans/foo_2026-01-01" ]
}

@test "to_host_path leaves a bare /app (no subpath) unchanged" {
    # Real callers always pass a subpath (e.g. /app/tmp/clone-123); a bare
    # "/app" has no trailing slash to strip and is left as-is rather than
    # guessed at.
    run bash -c "source '$SCRIPT_PATH' && HOST_PROJECT_DIR=/srv/epyon && to_host_path '/app'"
    [ "$status" -eq 0 ]
    [ "$output" = "/app" ]
}

# ── discover_dockerfile_base_images() ────────────────────────────────────────

@test "discover_dockerfile_base_images only reports the final stage of a multi-stage Dockerfile" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    cat > "${tmp_target}/Dockerfile" <<'DOCKERFILE'
FROM golang:1.24.13-alpine AS builder
FROM python:3.12-slim-bookworm AS runtime
DOCKERFILE
    run bash -c "source '$SCRIPT_PATH' && discover_dockerfile_base_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == "python:3.12-slim-bookworm" ]]
    [[ "$output" != *"golang"* ]]
}

@test "discover_dockerfile_base_images strips CRLF line endings from image names" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    printf 'FROM registry.access.redhat.com/ubi8/ubi:latest\r\nRUN true\r\n' > "${tmp_target}/Dockerfile"
    run bash -c "source '$SCRIPT_PATH' && discover_dockerfile_base_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == "registry.access.redhat.com/ubi8/ubi:latest" ]]
}

@test "discover_dockerfile_base_images skips the whole Dockerfile when the final stage is an unresolved build-arg" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    cat > "${tmp_target}/Dockerfile" <<'DOCKERFILE'
FROM reg.internal.example/python:3.12-dev AS builder
FROM ${RUNTIME_IMAGE}
DOCKERFILE
    run bash -c "source '$SCRIPT_PATH' && discover_dockerfile_base_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "discover_dockerfile_base_images resolves a build-arg using its ARG default (works on Bash 3.2)" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    cat > "${tmp_target}/Dockerfile" <<'DOCKERFILE'
ARG BUILD_IMAGE=123456789012.dkr.ecr.us-gov-east-1.amazonaws.com/app/node:22-dev
ARG SERVE_IMAGE="reg.example/nginx:1.31"
FROM ${BUILD_IMAGE} AS build
FROM $SERVE_IMAGE
DOCKERFILE
    run bash -c "source '$SCRIPT_PATH' && discover_dockerfile_base_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == "reg.example/nginx:1.31" ]]
}

@test "discover_dockerfile_base_images resolves a final FROM that references an earlier named stage" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    cat > "${tmp_target}/Dockerfile" <<'DOCKERFILE'
FROM ubuntu:22.04 AS base
FROM base AS runtime
DOCKERFILE
    run bash -c "source '$SCRIPT_PATH' && discover_dockerfile_base_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == "ubuntu:22.04" ]]
}

@test "discover_dockerfile_base_images still reports a single-stage Dockerfile's only image" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    cat > "${tmp_target}/Dockerfile" <<'DOCKERFILE'
FROM ubuntu:24.04
DOCKERFILE
    run bash -c "source '$SCRIPT_PATH' && discover_dockerfile_base_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == "ubuntu:24.04" ]]
}

@test "discover_dockerfile_base_images skips FROM scratch final stages" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    cat > "${tmp_target}/Dockerfile" <<'DOCKERFILE'
FROM golang:1.24.13-alpine AS src
FROM scratch
DOCKERFILE
    run bash -c "source '$SCRIPT_PATH' && discover_dockerfile_base_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

# ── discover_dockerfile_paths() ──────────────────────────────────────────────

@test "discover_dockerfile_paths finds a Dockerfile nested in a subdirectory" {
    # Regression: run-build-scan.sh used to only look at the target root, so
    # monorepo-style targets (e.g. ui/Dockerfile) never actually got built.
    local tmp_target
    tmp_target="$(mktemp -d)"
    mkdir -p "${tmp_target}/ui"
    cat > "${tmp_target}/ui/Dockerfile" <<'DOCKERFILE'
FROM alpine:3.20
DOCKERFILE
    run bash -c "source '$SCRIPT_PATH' && discover_dockerfile_paths '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == *"ui/Dockerfile" ]]
}

@test "discover_dockerfile_paths excludes node_modules and .git" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    mkdir -p "${tmp_target}/node_modules/some-pkg" "${tmp_target}/.git"
    echo "FROM alpine" > "${tmp_target}/node_modules/some-pkg/Dockerfile"
    echo "FROM alpine" > "${tmp_target}/.git/Dockerfile"
    echo "FROM alpine" > "${tmp_target}/Dockerfile"
    run bash -c "source '$SCRIPT_PATH' && discover_dockerfile_paths '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == *"/Dockerfile" ]]
    [[ "$output" != *"node_modules"* ]]
    [[ "$output" != *".git/"* ]]
}

# ── classify_docker_pull_failure() ───────────────────────────────────────────

@test "classify_docker_pull_failure identifies Docker Hub anonymous rate limiting, not a credentials problem" {
    run bash -c "source '$SCRIPT_PATH' && classify_docker_pull_failure 'python:3.12-slim-bookworm' 'toomanyrequests: You have reached your pull rate limit'"
    [ "$status" -eq 0 ]
    [[ "$output" == *"rate limit"* ]]
    [[ "$output" == *"NOT a credentials"* ]]
}

@test "classify_docker_pull_failure identifies genuine registry authentication failures" {
    run bash -c "source '$SCRIPT_PATH' && classify_docker_pull_failure 'internal.example.com/foo:bar' 'unauthorized: authentication required'"
    [ "$status" -eq 0 ]
    [[ "$output" == *"authentication was required"* ]]
    [[ "$output" == *"docker login"* ]]
}

@test "classify_docker_pull_failure identifies an unknown/nonexistent tag" {
    run bash -c "source '$SCRIPT_PATH' && classify_docker_pull_failure 'ubuntu:99.99' 'manifest for ubuntu:99.99 not found: manifest unknown'"
    [ "$status" -eq 0 ]
    [[ "$output" == *"could not be found"* ]]
    [[ "$output" == *"Not a credentials problem"* ]]
}

@test "classify_docker_pull_failure falls back to a generic network/registry reason for unrecognized errors" {
    run bash -c "source '$SCRIPT_PATH' && classify_docker_pull_failure 'ubuntu:22.04' 'TLS handshake timeout'"
    [ "$status" -eq 0 ]
    [[ "$output" == *"not necessarily missing credentials"* ]]
}

# ── discover_manifest_images() / discover_target_images() ────────────────────

@test "discover_manifest_images reads image: values from Kubernetes and Compose manifests only" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    mkdir -p "${tmp_target}/k8s" "${tmp_target}/.github/workflows"
    cat > "${tmp_target}/k8s/kc.yaml" <<'YAML'
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      initContainers:
        - image: "busybox:1.37" # init
      containers:
        - image: quay.io/keycloak/keycloak:26.8.2
        - image: {{ .Values.img }}
        - image: $VAR/x
YAML
    printf 'services:\n  db:\n    image: postgres:16\n' > "${tmp_target}/docker-compose.yml"
    printf 'apiVersion: v1\nimage: ci-only:1\n' > "${tmp_target}/.github/workflows/a.yml"
    printf 'foo:\n  image: not-a-manifest:1\n' > "${tmp_target}/other.yaml"
    run bash -c "source '$SCRIPT_PATH' && discover_manifest_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == $'busybox:1.37\npostgres:16\nquay.io/keycloak/keycloak:26.8.2' ]]
}

@test "discover_target_images lists Dockerfile images first, then manifest images, without duplicates" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    printf 'FROM python:3.12-slim\n' > "${tmp_target}/Dockerfile"
    printf 'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - image: aaa/first:1\n    - image: python:3.12-slim\n' > "${tmp_target}/pod.yaml"
    run bash -c "source '$SCRIPT_PATH' && discover_target_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == $'python:3.12-slim\naaa/first:1' ]]
}

@test "discover_manifest_images drops images matching a non-expired path ignore glob" {
    local tmp_target
    tmp_target="$(mktemp -d)"
    printf 'apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - image: ecr.example.com/app/api:1\n    - image: quay.io/keycloak/keycloak:26.8.2\n' > "${tmp_target}/pod.yaml"
    cat > "${tmp_target}/.epyon-ignore.yml" <<'YAML'
version: "1.0"
ignores:
  - type: path
    value: "ecr.example.com/*"
    reason: "not pulled"
    approved_by: "ISSO"
    expires: "2999-01-01"
YAML
    run bash -c "source '$SCRIPT_PATH' && discover_manifest_images '$tmp_target'"
    rm -rf "$tmp_target"
    [ "$status" -eq 0 ]
    [[ "$output" == "quay.io/keycloak/keycloak:26.8.2" ]]
}
