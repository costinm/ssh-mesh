#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

export CARGO_TARGET_DIR="${SSH_MESH_CARGO_TARGET_DIR:-$PWD/target}"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
export RUSTUP_AUTO_INSTALL=0
TARGET="${MESH_BUILD_TARGET:-x86_64-unknown-linux-musl}"
RELEASE="$CARGO_TARGET_DIR/$TARGET/release"
BIN_TARGETS=(h2t meshkeys mesh-init ssh-mesh mesh mesh9p sftp-server ssh-config mesh-schema)

use_env() {
    local env=$1 ref=$2 check=${3:-} p
    [[ -n $check ]] && command -v "$check" >/dev/null 2>&1 && return 0
    for p in "${HOME:-}/opt/$env/bin/activate" "/mnt/$env/bin/activate" "/opt/$env/bin/activate"; do
        if [[ -r $p ]]; then . "$p"; return 0; fi
    done
    printf 'Missing %s. Setup:\n  nix build %s -o ~/opt/%s\n' "$env" "$ref" "$env" >&2
    return 1
}

build() {
    local locked=(--locked)
    use_env rust-dev "path:devenv#rust-dev" cargo-zigbuild
    grep -qs '^# BEGIN LOCAL DEV OVERRIDE$' .cargo/config.toml 2>/dev/null && locked=()
    if [[ $# -eq 1 ]]; then
        cargo zigbuild "${locked[@]}" --target "$TARGET" --release -p "$1"
    elif [[ $# -eq 0 ]]; then
        cargo zigbuild "${locked[@]}" --target "$TARGET" --release --workspace --bins
    else
        echo "Usage: scripts/build.sh build [PACKAGE]" >&2
        return 2
    fi
}

arm() {
    MESH_BUILD_TARGET=aarch64-unknown-linux-musl TARGET=aarch64-unknown-linux-musl \
        RELEASE="$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release" build "$@"
}

find_fval_gen() {
    if [[ -n ${FVAL_GEN:-} && -x $FVAL_GEN ]]; then
        printf '%s\n' "$FVAL_GEN"; return 0
    fi
    if command -v fval-gen >/dev/null 2>&1; then
        command -v fval-gen; return 0
    fi
    local p
    for p in "${HOME:-}/opt/ssh-mesh-dev/bin/fval-gen" "/opt/ssh-mesh-dev/bin/fval-gen"; do
        if [[ -x $p ]]; then printf '%s\n' "$p"; return 0; fi
    done
    return 1
}

dist() {
    local dest="${1:-target/dist/opt/ssh-mesh}" name fval_gen="" tmp_schema=""
    rm -rf "$dest"
    install -Dm755 -t "$dest/bin" "${BIN_TARGETS[@]/#/$RELEASE/}" bin/run_bwrap.sh bin/run_podman.sh
    mkdir -p "$dest/share/mesh-init/defaults"
    cp -a crates/mesh-init/defaults/. "$dest/share/mesh-init/defaults/"
    fval_gen="$(find_fval_gen || true)"
    for name in mesh-init ssh-mesh; do
        install -Dm644 -t "$dest/share/mesh/schemas/$name/1" \
            "crates/$name/resources/schema.json" "crates/$name/resources/tools.json"
        if [[ -n $fval_gen && -f "proto/$name.proto" ]]; then
            tmp_schema="$(mktemp)"
            "$fval_gen" --proto "proto/$name.proto" \
                --out-schema-fval "$tmp_schema" || { rm -f "$tmp_schema"; return 1; }
            chmod 644 "$tmp_schema"
            mv "$tmp_schema" "$dest/share/mesh/schemas/$name/1/schema.fval"
        elif [[ -x "$RELEASE/mesh-schema" ]]; then
            tmp_schema="$(mktemp)"
            "$RELEASE/mesh-schema" export --dir "$dest/share/mesh/schemas" \
                --format cbor "$name" > "$tmp_schema" || { rm -f "$tmp_schema"; return 1; }
            chmod 644 "$tmp_schema"
            mv "$tmp_schema" "$dest/share/mesh/schemas/$name/1/schema.fval"
        fi
    done
}

cfs() {
    local image="${1:-ssh-mesh}"
    dist
    PATH="$PATH:${HOME:-}/opt/cfs/bin:/mnt/cfs/bin:/opt/cfs/bin" \
        command cfs import --normalize --image "$image" target/dist/opt/ssh-mesh
}

cmd="${1:-build}"
[[ $# -eq 0 ]] || shift
case "$cmd" in
    build|rust) build "$@" ;;
    arm) arm "$@" ;;
    dist) dist "$@" ;;
    cfs) cfs "$@" ;;
    *) echo 'Usage: scripts/build.sh [build|arm|dist|cfs]' >&2; exit 2 ;;
esac
