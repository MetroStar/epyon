#!/usr/bin/env bats

# Unit tests for epyon_dockerhub_login in ecr-login.sh

setup() {
    export TMPD="$(mktemp -d)"
    cat > "$TMPD/docker" <<'S'
#!/bin/bash
echo "$@" > "$TMPD/args"
cat > "$TMPD/stdin"
S
    chmod +x "$TMPD/docker"
    export PATH="$TMPD:$PATH"
    source "${BATS_TEST_DIRNAME}/../../scripts/shell/ecr-login.sh"
}

teardown() { rm -rf "$TMPD"; }

@test "dockerhub login passes the token on stdin, not argv" {
    DOCKERHUB_USERNAME=me DOCKERHUB_TOKEN=s3cret run epyon_dockerhub_login
    [ "$status" -eq 0 ]
    grep -q -- "--username me --password-stdin" "$TMPD/args"
    ! grep -q s3cret "$TMPD/args"
    [ "$(cat "$TMPD/stdin")" = "s3cret" ]
}

@test "dockerhub login is a no-op without credentials" {
    run epyon_dockerhub_login
    [ "$status" -eq 0 ]
    [ ! -f "$TMPD/args" ]
}
