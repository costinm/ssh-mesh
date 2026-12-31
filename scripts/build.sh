#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

export CARGO_TARGET_DIR="${SSH_MESH_CARGO_TARGET_DIR:-$PWD/target}"
export RUSTUP_AUTO_INSTALL=0
TARGET="${MESH_BUILD_TARGET:-x86_64-unknown-linux-musl}"
RELEASE="$CARGO_TARGET_DIR/$TARGET/release"
BIN_TARGETS=(h2t meshkeys mesh-init ssh-mesh mesh mesh9p sftp-server ssh-config mesh-schema fval-gen celc cfs nix-cfs cfs-oci)

if [[ -z ${OPT:-} ]]; then
    [[ -d ${HOME:-}/opt ]] && OPT="$HOME/opt" || OPT=/opt
fi

use_env() {
    local env=$1 ref=$2 check=${3:-} p
    [[ -n $check ]] && command -v "$check" >/dev/null 2>&1 && return 0
    for p in "${OPT:+$OPT/$env/bin/activate}" "${HOME:-}/opt/$env/bin/activate" "/mnt/$env/bin/activate" "/opt/$env/bin/activate"; do
        [[ -n $p && -r $p ]] && { . "$p"; return 0; }
    done
    printf 'Missing %s. Setup:\n  nix build %s -o %s/%s\n' "$env" "$ref" "$OPT" "$env" >&2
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
        cargo zigbuild "${locked[@]}" --target "$TARGET" --release -p fval-gen -p micro-cel -p nix-composefs -p cfs-oci --bins
    else
        echo "Usage: scripts/build.sh build [PACKAGE]" >&2
        return 2
    fi
}

arm() {
    MESH_BUILD_TARGET=aarch64-unknown-linux-musl TARGET=aarch64-unknown-linux-musl \
        RELEASE="$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release" build "$@"
}

dist() {
    local dest="${1:-target/dist/opt/ssh-mesh}" name fval_gen="" mesh_schema="" tmp_schema=""
    rm -rf "$dest"
    install -Dm755 -t "$dest/bin" "${BIN_TARGETS[@]/#/$RELEASE/}" bin/run_bwrap.sh bin/run_podman.sh
    mkdir -p "$dest/share/mesh-init/defaults"
    cp -a crates/mesh-init/defaults/. "$dest/share/mesh-init/defaults/"
    if [[ $TARGET == "$(uname -m)-unknown-linux-musl" && -x "$RELEASE/fval-gen" ]]; then
        fval_gen="$RELEASE/fval-gen"
    else
        fval_gen="$(command -v fval-gen || true)"
    fi
    if [[ $TARGET == "$(uname -m)-unknown-linux-musl" && -x "$RELEASE/mesh-schema" ]]; then
        mesh_schema="$RELEASE/mesh-schema"
    else
        mesh_schema="$(command -v mesh-schema || true)"
    fi
    for name in mesh-init ssh-mesh mesh; do
        install -Dm644 -t "$dest/share/mesh/schemas/$name/1" \
            "crates/$name/resources/schema.json"
        if [[ -n $fval_gen && -f "proto/$name.proto" ]]; then
            tmp_dir="$(mktemp -d)"
            if [[ $name == mesh && -f "proto/trace.proto" ]]; then
                "$fval_gen" --proto "proto/mesh.proto" --proto "proto/trace.proto" --proto "proto/telemetry.proto" \
                    --out-schema-dir "$tmp_dir" --out-schema-stem "$name" \
                    || { rm -rf "$tmp_dir"; return 1; }
            elif [[ $name == mesh-init ]]; then
                "$fval_gen" \
                    --proto "proto/auth.proto" --proto "proto/trace.proto" --proto "proto/triggers.proto" \
                    --proto "proto/mesh-init.proto" \
                    --out-schema-dir "$tmp_dir" --out-schema-stem "$name" \
                    || { rm -rf "$tmp_dir"; return 1; }
            elif [[ $name == ssh-mesh ]]; then
                "$fval_gen" \
                    --proto "proto/auth.proto" --proto "proto/peers.proto" --proto "proto/trace.proto" --proto "proto/triggers.proto" \
                    --proto "proto/ssh-mesh.proto" \
                    --out-schema-dir "$tmp_dir" --out-schema-stem "$name" \
                    || { rm -rf "$tmp_dir"; return 1; }
            else
                "$fval_gen" --proto "proto/$name.proto" \
                    --out-schema-dir "$tmp_dir" --out-schema-stem "$name" \
                    || { rm -rf "$tmp_dir"; return 1; }
            fi
            install -Dm644 "$tmp_dir/$name.schema.fval" "$dest/share/mesh/schemas/$name/1/schema.fval"
            install -Dm644 "$tmp_dir/$name.min.fval" "$dest/share/mesh/schemas/$name/1/schema.min.fval"
            rm -rf "$tmp_dir"
        elif [[ -n $mesh_schema ]]; then
            tmp_schema="$(mktemp)"
            "$mesh_schema" export --dir "$dest/share/mesh/schemas" \
                --format cbor "$name" > "$tmp_schema" || { rm -f "$tmp_schema"; return 1; }
            chmod 644 "$tmp_schema"
            mv "$tmp_schema" "$dest/share/mesh/schemas/$name/1/schema.fval"
        fi
    done
    if [[ -n $fval_gen ]]; then
        for name in peers auth triggers mesh-acme telemetry; do
            if [[ -f "proto/$name.proto" ]]; then
                tmp_dir="$(mktemp -d)"
                "$fval_gen" --proto "proto/$name.proto" \
                    --out-schema-dir "$tmp_dir" --out-schema-stem "$name" \
                    || { rm -rf "$tmp_dir"; return 1; }
                install -Dm644 "$tmp_dir/$name.schema.fval" "$dest/share/mesh/schemas/$name/1/schema.fval"
                install -Dm644 "$tmp_dir/$name.min.fval" "$dest/share/mesh/schemas/$name/1/schema.min.fval"
                rm -rf "$tmp_dir"
            fi
        done
    fi
}

cfs() {
    local image="${1:-ssh-mesh}"
    dist
    if [[ $TARGET == "$(uname -m)-unknown-linux-musl" && -x "$RELEASE/cfs" ]]; then
        "$RELEASE/cfs" import --normalize --image "$image" target/dist/opt/ssh-mesh
    else
        use_env rust-dev "path:devenv#rust-dev" cfs
        command cfs import --normalize --image "$image" target/dist/opt/ssh-mesh
    fi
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
