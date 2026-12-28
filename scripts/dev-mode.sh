#!/usr/bin/env bash
# Explicit local-dev mode toggle for sibling fval and nix-composefs checkouts.
#
#   scripts/dev-mode.sh on      write the [patch] override block into
#                               .cargo/config.toml and install the
#                               check-only pre-commit hook
#   scripts/dev-mode.sh off     remove both (git-pinned standalone mode)
#   scripts/dev-mode.sh status    show override, hook, sibling, and lockfile state
#
# Activate rust-dev (. ~/opt/rust-dev/bin/activate) before running cargo.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

cfg="$REPO/.cargo/config.toml"
hook_src="$REPO/scripts/pre-commit.sh"
UPSTREAM_CRATES='^(fval|frpc|fval-schema|fval-convert|fval-gen|micro-cel|nix-composefs|cfs-9p|cfs-cas|cfs-oci|cfs-sig|composefs|composefs-sync|fs-verity|mnt-rt)$'

resolve_fval() {
    local dir="${FVAL_DIR:-}"
    if [ -z "$dir" ]; then
        local candidate
        for candidate in "$REPO/../../fval" "$REPO/../fval"; do
            if [ -f "$candidate/crates/fval/Cargo.toml" ]; then
                dir="$candidate"
                break
            fi
        done
    fi
    if [ -n "$dir" ] && [ -f "$dir/crates/fval/Cargo.toml" ]; then
        (cd "$dir" && pwd -P)
        return 0
    fi
    return 1
}

resolve_nix_composefs() {
    local dir="${NIX_COMPOSEFS_DIR:-}"
    if [ -z "$dir" ]; then
        local candidate
        for candidate in "$REPO/../../nix-composefs" "$REPO/../nix-composefs"; do
            if [ -f "$candidate/crates/cfs-cas/Cargo.toml" ]; then
                dir="$candidate"
                break
            fi
        done
    fi
    if [ -n "$dir" ] && [ -f "$dir/crates/cfs-cas/Cargo.toml" ]; then
        (cd "$dir" && pwd -P)
        return 0
    fi
    return 1
}

hooks_dir() {
    command -v git >/dev/null 2>&1 || return 1
    local d
    d="$(git -C "$REPO" rev-parse --git-path hooks 2>/dev/null)" || return 1
    [ -n "$d" ] || return 1
    case "$d" in
        /*) printf '%s\n' "$d" ;;
        *) printf '%s\n' "$REPO/$d" ;;
    esac
}

hook_is_ours() {
    local hd h target expected
    hd="$(hooks_dir)" || return 1
    h="$hd/pre-commit"
    [ -L "$h" ] || return 1
    target="$(readlink -f "$h" 2>/dev/null || true)"
    expected="$(readlink -f "$hook_src" 2>/dev/null || printf '%s' "$hook_src")"
    [ "$target" = "$expected" ]
}

override_active() {
    [ -f "$cfg" ] && grep -q '^# BEGIN LOCAL DEV OVERRIDE$' "$cfg" 2>/dev/null
}

lock_has_dev_artifacts() {
    local lock="$1"
    awk -v pat="$UPSTREAM_CRATES" '
        function flush_pkg() {
            if (in_pkg && pkg_name ~ pat && !has_source) { err = 1 }
        }
        { gsub(/\r$/, "") }
        /^[[:space:]]*\[\[package\]\][[:space:]]*$/ {
            flush_pkg()
            in_pkg = 1
            pkg_name = ""
            has_source = 0
            next
        }
        /^[[:space:]]*\[\[patch\.unused\]\][[:space:]]*$/ {
            flush_pkg()
            in_pkg = 0
            err = 1
            next
        }
        /^[[:space:]]*\[\[/ {
            flush_pkg()
            in_pkg = 0
            next
        }
        in_pkg && /^name[[:space:]]*=[[:space:]]*"/ {
            split($0, parts, "\"")
            pkg_name = parts[2]
            next
        }
        in_pkg && /^source[[:space:]]*=/ {
            has_source = 1
            next
        }
        END {
            flush_pkg()
            exit err
        }
    ' "$lock"
}

remove_block() {
    [ -f "$cfg" ] || return 0
    sed '/# BEGIN LOCAL DEV OVERRIDE/,/# END LOCAL DEV OVERRIDE/d' \
        "$cfg" > "$cfg.tmp"
    if grep -q '[^[:space:]]' "$cfg.tmp"; then
        cp "$cfg.tmp" "$cfg"
    else
        rm -f "$cfg"
        rmdir "$REPO/.cargo" 2>/dev/null || true
    fi
    rm -f "$cfg.tmp"
}

case "${1:-status}" in
on)
    dir="$(resolve_fval)" || {
        echo "dev-mode: no fval sibling checkout found; set FVAL_DIR" >&2
        exit 1
    }
    remove_block
    mkdir -p "$REPO/.cargo"
    if [ -s "$cfg" ] && [ -n "$(tail -c1 "$cfg")" ]; then
        printf '\n' >> "$cfg"
    fi
    url="${FVAL_GIT_URL:-https://github.com/costinm/fval}"
    cfs_url="${NIX_COMPOSEFS_GIT_URL:-https://github.com/costinm/nix-composefs}"
    cat >> "$cfg" <<EOF
# BEGIN LOCAL DEV OVERRIDE
[patch."$url"]
fval = { path = "$dir/crates/fval" }
frpc = { path = "$dir/crates/frpc" }
fval-schema = { path = "$dir/crates/fval-schema" }
fval-convert = { path = "$dir/crates/fval-convert" }
fval-gen = { path = "$dir/crates/fval-gen" }
micro-cel = { path = "$dir/crates/cel" }
EOF
    if cfs_dir="$(resolve_nix_composefs)"; then
        cat >> "$cfg" <<EOF

[patch."$cfs_url"]
nix-composefs = { path = "$cfs_dir" }
cfs-9p = { path = "$cfs_dir/crates/cfs-9p" }
cfs-cas = { path = "$cfs_dir/crates/cfs-cas" }
cfs-oci = { path = "$cfs_dir/crates/cfs-oci" }
cfs-sig = { path = "$cfs_dir/crates/cfs-sig" }
composefs = { path = "$cfs_dir/crates/composefs" }
composefs-sync = { path = "$cfs_dir/crates/composefs-sync" }
fs-verity = { path = "$cfs_dir/crates/fs-verity" }
mnt-rt = { path = "$cfs_dir/crates/mnt-rt" }
EOF
    fi
    printf '# END LOCAL DEV OVERRIDE\n' >> "$cfg"
    hd="$(hooks_dir || true)"
    if [ -n "$hd" ]; then
        mkdir -p "$hd"
        h="$hd/pre-commit"
        if [ ! -e "$h" ] && [ ! -L "$h" ]; then
            ln -s "$hook_src" "$h"
        elif hook_is_ours; then
            ln -sfn "$hook_src" "$h"
        else
            echo "dev-mode: note: leaving the existing hook at $h untouched" >&2
        fi
    fi
    if [ -n "${cfs_dir:-}" ]; then
        echo "dev-mode: local dev ON (fval: $dir, nix-composefs: $cfs_dir)"
    else
        echo "dev-mode: local dev ON (fval sibling: $dir)"
    fi
    ;;
off)
    remove_block
    if hook_is_ours; then
        rm -f "$(hooks_dir)/pre-commit"
    fi
    echo "dev-mode: local dev OFF (git-pinned)"
    ;;
status)
    if override_active; then
        echo "patch block: ON"
    else
        echo "patch block: off"
    fi
    if hook_is_ours 2>/dev/null; then
        echo "pre-commit hook: installed"
    else
        echo "pre-commit hook: not installed"
    fi
    if dir="$(resolve_fval)"; then
        echo "fval sibling: $dir"
    else
        echo "fval sibling: none"
    fi
    if cfs_dir="$(resolve_nix_composefs)"; then
        echo "nix-composefs sibling: $cfs_dir"
    else
        echo "nix-composefs sibling: none"
    fi
    if [ -f "$REPO/Cargo.lock" ] && ! lock_has_dev_artifacts "$REPO/Cargo.lock"; then
        echo "lockfiles: local-dev artifacts in Cargo.lock"
    else
        echo "lockfiles: clean"
    fi
    ;;
*)
    echo "Usage: scripts/dev-mode.sh on|off|status" >&2
    exit 2
    ;;
esac
