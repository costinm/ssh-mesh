#!/bin/bash
set -euo pipefail

# Keep the Dockerfile in sync

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

# Expects an activated rust-dev environment (. ~/opt/rust-dev/bin/activate).
export CARGO_TARGET_DIR="${SSH_MESH_CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
MESH_BUILD_TARGET="${MESH_BUILD_TARGET:-x86_64-unknown-linux-musl}"
RELEASE_DIR="$CARGO_TARGET_DIR/$MESH_BUILD_TARGET/release"
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

#RUST_FLAGS="-j 1"

export DEST=${DEST:-/opt/ssh-mesh}

CRATES="mesh-init ssh-mesh mesh mesh-cli mesh9p sftp-server ssh-config"
BIN_TARGETS="h2t meshkeys mesh-init ssh-mesh mesh mesh9p sftp-server ssh-config"

help() {
    cat <<'EOF'
Usage: scripts/build.sh [command] [args...]

Default command:
  scripts/build.sh
      Build Rust musl release binaries and create distributable artifacts under
      target/dist, including target/dist/opt.

  docs/examples/start_all.sh
      Start host1, host2, host3-vm, and activated app environments.

Common commands:
  help                 Show this help.
  rust [PACKAGE]       Build all x86_64 musl release crates, or one package.
  test NAME            Build and run a focused test from tests/test_NAME.sh.
  deploy_examples      Compatibility alias for dist.
  stage_examples       Compatibility alias for staging target/dist/opt.
  stage_example_tree   Refresh checked-in example files under target/examples.
  dist [path]          Build release binaries into an install-like tree.
  cfs                  Build and import ssh-mesh into the shared ComposeFS store.
  install [path]       Install runtime binaries and scripts. Default: /opt/ssh-mesh.

Note: VM builds (EROFS rootfs, kernel profile, vm-tools) and VM tests are now
      owned by the initos repo (https://github.com/costinm/initos).
      Use 'nix build ./vm#default' there for VM artifacts.

Environment:
  MESH_BUILD_TARGET        Release target; defaults to x86_64-unknown-linux-musl.
  SSH_MESH_CARGO_TARGET_DIR  Cargo output directory. Default: target.
  SSH_MESH_BUSYBOX         Busybox path used for staged target/dist/opt/busybox.
EOF
}

copy_runtime_bins() {
    local src="$1"
    local dest="$2"
    shift 2
    local bin
    mkdir -p "$dest"
    for bin in "$@"; do
        command install -m755 "$src/$bin" "$dest/"
    done
}

find_busybox() {
    local busybox="${1:-}"

    if [ -n "$busybox" ] && [ -x "$busybox" ]; then
        printf '%s\n' "$busybox"
        return 0
    fi
    if [ -x "/opt/busybox/bin/busybox" ]; then
        printf '%s\n' "/opt/busybox/bin/busybox"
        return 0
    fi
    if [ -x "${HOME:-}/opt/ssh-mesh-dev/nix/runtime-deps/opt/busybox/bin/busybox" ]; then
        printf '%s\n' "${HOME}/opt/ssh-mesh-dev/nix/runtime-deps/opt/busybox/bin/busybox"
        return 0
    fi
    if command -v busybox >/dev/null 2>&1; then
        command -v busybox
        return 0
    fi
    if [ -x "/usr/bin/busybox" ]; then
        printf '%s\n' "/usr/bin/busybox"
        return 0
    fi

    return 1
}

install_busybox_tree() {
    local busybox="$1"
    local dest="$2"

    rm -rf "$dest/bin"
    mkdir -p "$dest/bin"
    cp -f "$busybox" "$dest/bin/busybox"
    chmod +x "$dest/bin/busybox"
    (
        cd "$dest/bin"
        for applet in $(./busybox --list); do
            if [ "$applet" != "busybox" ] && [ ! -e "$applet" ]; then
                ln -s busybox "$applet"
            fi
        done
    )
}

stage_opt_tree() {
    local src="$1"
    local opt="$2"
    local busybox="$3"
    local package="$opt/ssh-mesh"
    local name

    rm -rf "$package" "$opt/busybox"
    copy_runtime_bins "$src" "$package/bin" $BIN_TARGETS mesh-schema
    command install -m755 bin/run_bwrap.sh bin/run_podman.sh "$package/bin/"
    for name in mesh-init ssh-mesh; do
        command install -Dm644 -t "$package/share/mesh/schemas/$name/1" \
            crates/"$name"/resources/schema.json crates/"$name"/resources/tools.json
    done

    install_busybox_tree "$busybox" "$opt/busybox"
}

stage_examples() {
    local src="${1:-}"
    local root="${2:-$PWD/target/dist}"
    local opt="$root/opt"
    local busybox

    if [ -z "$src" ]; then
        if [ -d "target/x86_64-unknown-linux-musl/release" ]; then
            src="target/x86_64-unknown-linux-musl/release"
        else
            src="target/debug"
        fi
    fi

    if [ ! -d "$src" ]; then
        echo "Example binary source does not exist: $src" >&2
        return 1
    fi

    busybox="$(find_busybox "${SSH_MESH_BUSYBOX:-}")" || {
        echo "Missing required busybox; set SSH_MESH_BUSYBOX=/path/to/busybox" >&2
        return 1
    }

    echo "Staging examples from $src"
    echo "  artifact root: $root"
    echo "  opt root:   $opt"

    mkdir -p "$root"
    stage_opt_tree "$src" "$opt" "$busybox"

    echo "Artifacts staged under $root"
}

stage_example_tree() {
    local root="${1:-$PWD/target/examples}"
    local opt="${2:-$PWD/target/dist/opt}"

    if [ ! -d "docs/examples" ]; then
        echo "Missing docs/examples source tree" >&2
        return 1
    fi
    if [ ! -d "$opt/ssh-mesh/bin" ]; then
        echo "Missing staged /opt tree under $opt; run scripts/build.sh first" >&2
        return 1
    fi

    echo "Refreshing example tree under $root"
    rm -rf "$root"
    mkdir -p "$root" "$root/bin"
    cp -a docs/examples/. "$root/"
    cp -a "$opt/ssh-mesh/bin/." "$root/bin/"
    if [ -x "$opt/busybox/bin/busybox" ]; then
        cp -f "$opt/busybox/bin/busybox" "$root/bin/busybox"
        chmod +x "$root/bin/busybox"
    fi
}

rust() {
    local target="$MESH_BUILD_TARGET"
    local locked=(--locked)
    if grep -qs '^# BEGIN LOCAL DEV OVERRIDE$' .cargo/config.toml; then
        locked=()
    fi
    if [ "$#" -gt 1 ]; then
        echo "Usage: scripts/build.sh rust [PACKAGE]" >&2
        return 2
    fi
    case "$target" in
        *-linux-musl|*-linux-musleabihf) ;;
        *) echo "Unsupported release target (expected Linux musl): $target" >&2; return 2 ;;
    esac
    setup
    if [ "$#" -eq 1 ]; then
        echo "Building release package $1 with musl..."
        cargo zigbuild "${locked[@]}" --target "$target" --release -p "$1"
    else
        echo "Building release binaries with musl..."
        cargo zigbuild "${locked[@]}" --target "$target" --release --workspace --bins
    fi
}

deploy_examples() {
    local src="${1:-target/x86_64-unknown-linux-musl/release}"
    local root="${2:-$PWD/target/dist}"

    stage_examples "$src" "$root"
    stage_example_tree "$PWD/target/examples" "$root/opt"
}

default() {
    rust
    dist
    stage_example_tree "$PWD/target/examples" "$PWD/target/dist/opt"
}

setup() {
    if ! command -v zig >/dev/null || ! command -v cargo-zigbuild >/dev/null; then
        echo "Missing zig or cargo-zigbuild; activate rust-dev (. ~/opt/rust-dev/bin/activate)" >&2
        return 1
    fi
}
debug() {
    setup
    cargo zigbuild --target x86_64-unknown-linux-musl --workspace --bins
}

release() {

    _all x86_64-unknown-linux-musl --release
}

arm() {
    _all aarch64-unknown-linux-musl --release
}

_all() {
    local target=$1
    local mode=$2

    setup
    for bin in $CRATES; do
        cargo zigbuild ${RUST_FLAGS:-} --target "$target" ${mode} -p "$bin"
    done
}

push() {
    # Can't push debug builds - the embeded files are loaded from disk.
    release
    scp target/x86_64-unknown-linux-musl/release/{mesh-init,ssh-mesh} a1:/data/INITOS/bin
}

cfs() {
    default
    command cfs import --normalize --image ssh-mesh target/dist/opt/ssh-mesh
}

dist() {
    local dest="${1:-$PWD/target/dist}"
    local release_dir="${2:-$RELEASE_DIR}"
    local busybox bin headers

    if [ ! -x "$release_dir/ssh-mesh" ]; then
        rust
    fi

    for bin in $BIN_TARGETS mesh-schema; do
        headers=$(readelf -lWd "$release_dir/$bin")
        if [[ $headers == *INTERP* || $headers == *NEEDED* ]]; then
            echo "Dynamic dependency in $release_dir/$bin" >&2
            return 1
        fi
    done

    busybox="$(find_busybox "${SSH_MESH_BUSYBOX:-}")" || {
        echo "Missing required busybox; set SSH_MESH_BUSYBOX=/path/to/busybox" >&2
        return 1
    }

    echo "Creating dist artifacts under $dest"
    mkdir -p "$dest"
    stage_opt_tree "$release_dir" "$dest/opt" "$busybox"

    echo "Dist completed at $dest"
}

install() {
    local dest="${1:-/opt/ssh-mesh}"
    local release_dir="target/x86_64-unknown-linux-musl/release"
    
    mkdir -p "$dest/bin"

    rust

    echo "Installing runtime binaries to $dest/bin..."
    copy_runtime_bins "$release_dir" "$dest/bin" $BIN_TARGETS
    
    echo "Copying scripts..."
    cp -r bin/* "$dest/bin/"
    chmod +x "$dest/bin/"*

    echo "Install completed at $dest"
}

# Build aarch64 release binaries into a separate dist directory.
arm_release() {
    local dest="${1:-target/dist-aarch64}"
    mkdir -p "$dest/bin" "$dest/lib/arm64-v8a"

    echo "Building aarch64 release (musl) for runtime crates..."
    MESH_BUILD_TARGET=aarch64-unknown-linux-musl rust

    echo "Copying aarch64 binaries..."
    for bin in $BIN_TARGETS; do
        if [ -f "target/aarch64-unknown-linux-musl/release/$bin" ]; then
            cp "target/aarch64-unknown-linux-musl/release/$bin" "$dest/bin/"
        fi
    done

    echo "Copying scripts..."
    cp -r bin/* "$dest/bin/"
    chmod +x "$dest/bin/"*

    echo "aarch64 release completed at $dest"
}

# VM EROFS image, kernel profile, and vm-tools commands have moved to the initos repo.
# See https://github.com/costinm/initos — use 'nix build ./vm#default' there for VM artifacts.
# Use 'nix build ./vm#vm-scripts' for vrun and initos-init-vm.

build() {
    echo "=== 1. Building release binaries with musl ==="
    rust

    echo "=== 2. Creating dist artifacts ==="
    dist

    echo "=== 3. Refreshing example tree ==="
    stage_example_tree "$PWD/target/examples" "$PWD/target/dist/opt"
}

test_cmd() {
    local name="${1:-}"
    if [ -z "$name" ]; then
        echo "Usage: scripts/build.sh test NAME" >&2
        echo "Known tests: examples, ssh_mesh_activation, trace, cert_terminal_mesh_init, docker" >&2
        echo "Note: VM tests (test_vm_*) have moved to the initos repo." >&2
        return 2
    fi
    shift

    case "$name" in
        examples)
            build
            export PATH="$PWD/target/dist/opt/ssh-mesh/bin:${PATH:-}:$PWD/target/dist/opt/busybox/bin"
            tests/test_examples.sh
            ;;
        ssh_mesh_activation)
            rust
            stage_examples "target/x86_64-unknown-linux-musl/release" "$PWD/target/dist"
            export PATH="$PWD/target/dist/opt/ssh-mesh/bin:${PATH:-}:$PWD/target/dist/opt/busybox/bin"
            tests/test_ssh_mesh_activation.sh
            ;;
        trace)
            rust
            stage_examples "target/x86_64-unknown-linux-musl/release" "$PWD/target/dist"
            export PATH="$PWD/target/dist/opt/ssh-mesh/bin:${PATH:-}:$PWD/target/dist/opt/busybox/bin"
            tests/test_trace.sh "$@"
            ;;
        cert_terminal_mesh_init)
            rust
            stage_examples "target/x86_64-unknown-linux-musl/release" "$PWD/target/dist"
            export PATH="$PWD/target/dist/opt/ssh-mesh/bin:${PATH:-}:$PWD/target/dist/opt/busybox/bin"
            python3 tests/test_cert_terminal_mesh_init.py "$@"
            ;;
        docker)
            rust
            stage_examples "target/x86_64-unknown-linux-musl/release" "$PWD/target/dist"
            export PATH="$PWD/target/dist/opt/ssh-mesh/bin:${PATH:-}:$PWD/target/dist/opt/busybox/bin"
            tests/test_docker.sh "$@"
            ;;
        *)
            echo "Unknown test: $name" >&2
            echo "Run scripts/build.sh test with no NAME to list known tests." >&2
            echo "Note: VM tests (test_vm_*) have moved to the initos repo." >&2
            return 2
            ;;
    esac
}

main() {
    local cmd="${1:-default}"
    if [ "$#" -gt 0 ]; then
        shift
    fi

    case "$cmd" in
        -h|--help|help)
            help
            ;;
        default|rust|deploy_examples|stage_examples|stage_example_tree|setup|debug|release|arm|push|dist|cfs|install|arm_release|build)
            "$cmd" "$@"
            ;;
        test)
            test_cmd "$@"
            ;;
        *)
            echo "Unknown command: $cmd" >&2
            echo >&2
            help >&2
            return 2
            ;;
    esac
}

main "$@"
