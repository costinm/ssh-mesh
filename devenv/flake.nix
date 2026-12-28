{
  description = "Standalone Rust/MUSL/Zig development environment";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      overlays = [ (import rust-overlay) ];
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system overlays; };

          zig = pkgs.zig;
          cargo-zigbuild = pkgs.cargo-zigbuild.override { inherit zig; };

          rustTargets =
            if system == "x86_64-linux" then [
              "x86_64-unknown-linux-gnu"
              "x86_64-unknown-linux-musl"
              "aarch64-unknown-linux-musl"
              "armv7-unknown-linux-musleabihf"
              "x86_64-unknown-uefi"
              "aarch64-linux-android"
              "armv7-linux-androideabi"
              "i686-linux-android"
              "x86_64-linux-android"
              "riscv32imc-unknown-none-elf"
              "riscv32imac-unknown-none-elf"
              "riscv32imafc-unknown-none-elf"
            ] else [
              "aarch64-unknown-linux-gnu"
              "aarch64-unknown-linux-musl"
              "x86_64-unknown-linux-musl"
              "aarch64-linux-android"
            ];

          rust-sdk = pkgs.rust-bin.stable.latest.default.override {
            extensions = [ "rust-src" "rustfmt" "clippy" ];
            targets = rustTargets;
          };

          musl-toolchain =
            let
              cc = if system == "x86_64-linux" then pkgs.pkgsCross.musl64.stdenv.cc else pkgs.pkgsStatic.stdenv.cc;
              prefix = cc.targetPrefix;
              aliasTriple = if system == "x86_64-linux" then "x86_64-linux-musl" else "aarch64-linux-musl";
            in
            pkgs.runCommand "rust-dev-musl-toolchain" { } ''
              mkdir -p "$out/bin"
              for path in ${cc}/bin/*; do
                ln -s "$path" "$out/bin/$(basename "$path")"
              done
              for tool in gcc g++ cc c++ cpp ar as ld ld.bfd ld.gold nm objcopy objdump ranlib readelf size strings strip; do
                if [ -e "$out/bin/${prefix}$tool" ] && [ ! -e "$out/bin/${aliasTriple}-$tool" ]; then
                  ln -s "${prefix}$tool" "$out/bin/${aliasTriple}-$tool"
                fi
              done
              if [ -e "$out/bin/${prefix}gcc" ] && [ ! -e "$out/bin/musl-gcc" ]; then
                ln -s "${prefix}gcc" "$out/bin/musl-gcc"
              fi
            '';

          mkCrossMusl = name: crossSystem: triple:
            let
              cross = import nixpkgs { inherit system overlays crossSystem; };
              cc = cross.stdenv.cc;
              prefix = cc.targetPrefix;
            in
            pkgs.runCommand "rust-dev-${name}-toolchain" { } ''
              mkdir -p "$out/bin"
              for path in ${cc}/bin/*; do
                ln -s "$path" "$out/bin/$(basename "$path")"
              done
              for tool in gcc g++ cc c++ cpp ar as ld nm objcopy objdump ranlib readelf size strings strip; do
                if [ -e "$out/bin/${prefix}$tool" ] && [ ! -e "$out/bin/${triple}-$tool" ]; then
                  ln -s "${prefix}$tool" "$out/bin/${triple}-$tool"
                fi
              done
            '';

          crossMusl = pkgs.lib.optionals (system == "x86_64-linux") [
            musl-aarch64-toolchain
            musl-armv7-toolchain
          ];
          musl-aarch64-toolchain = mkCrossMusl "musl-aarch64"
            { config = "aarch64-unknown-linux-musl"; } "aarch64-unknown-linux-musl";
          musl-armv7-toolchain = mkCrossMusl "musl-armv7"
            { config = "armv7l-unknown-linux-musleabihf"; } "armv7-unknown-linux-musleabihf";

          rust-dev = pkgs.symlinkJoin {
            name = "rust-dev";
            paths = [
              rust-sdk
              pkgs.stdenv.cc
              zig
              cargo-zigbuild
              musl-toolchain
            ] ++ crossMusl ++ [
              pkgs.pkg-config
              pkgs.curl
              pkgs.python3
              pkgs.git
              pkgs.jq
            ];
            postBuild = ''
              cat > "$out/bin/activate" <<'EOF'
# Source this file (do not execute): . <devenv>/bin/activate
if [ -n "''${BASH_SOURCE:-}" ]; then
    _devenv_self="''${BASH_SOURCE[0]}"
elif [ -n "''${ZSH_VERSION:-}" ]; then
    _devenv_self="''${(%):-%x}"
else
    _devenv_self="$0"
fi
_devenv_dir="$(cd "$(dirname "$_devenv_self")" && pwd)"
case "$_devenv_dir" in
    */bin) _devenv_root="''${_devenv_dir%/bin}" ;;
    *) _devenv_root="$_devenv_dir" ;;
esac
_devenv_cache="''${XDG_CACHE_HOME:-''${HOME:-/tmp}/.cache}"

if [ -z "''${_DEVENV_OLD_PATH+x}" ]; then
    _DEVENV_OLD_PATH="''${PATH:-}"
fi
_DEVENV_SET_VARS="''${_DEVENV_SET_VARS:-}"

_devenv_set_default() {
    eval "[ -n \"\''${$1+x}\" ]" && return 0
    export "$1=$2"
    _DEVENV_SET_VARS="''${_DEVENV_SET_VARS:+''${_DEVENV_SET_VARS} }$1"
}
_devenv_set() {
    export "$1=$2"
    case " ''${_DEVENV_SET_VARS:-} " in
        *" $1 "*) ;;
        *) _DEVENV_SET_VARS="''${_DEVENV_SET_VARS:+''${_DEVENV_SET_VARS} }$1" ;;
    esac
}
_devenv_path_prepend() {
    [ -d "$1" ] || return 0
    local _old="''${PATH:-}" _new="" _part _ifs="$IFS"
    IFS=:
    for _part in $_old; do
        [ -n "$_part" ] || continue
        [ "$_part" = "$1" ] && continue
        _new="''${_new:+''${_new}:}$_part"
    done
    IFS="$_ifs"
    export PATH="$1''${_new:+:''${_new}}"
}
_devenv_path_append() {
    [ -d "$1" ] || return 0
    case ":''${PATH:-}:" in
        *":$1:"*) return 0 ;;
    esac
    export PATH="''${PATH:+''${PATH}:}$1"
}

_devenv_set RUST_DEV "$_devenv_root"
case "$_devenv_root" in
    /opt/*) _devenv_set_default OPT /opt ;;
    *) _devenv_set_default OPT "''${HOME:-}/opt" ;;
esac
_devenv_set_default CARGO_HOME "$_devenv_cache/cargo"
_devenv_set_default CARGO_ZIGBUILD_CACHE_DIR "$_devenv_cache/cargo-zigbuild"
_devenv_set_default ZIG_GLOBAL_CACHE_DIR "$_devenv_cache/zig"
_devenv_set_default ZIG_LOCAL_CACHE_DIR "$_devenv_cache/zig-local"
_devenv_set RUSTUP_AUTO_INSTALL 0

if [ -d "''${CARGO_HOME:-}/bin" ]; then
    _devenv_path_prepend "$CARGO_HOME/bin"
fi
_devenv_path_prepend "$_devenv_root/bin"
_devenv_path_append "$OPT/ssh-mesh/bin"
_devenv_path_append "$OPT/cfs/bin"

case ":''${DEVENV_ACTIVE:-}:" in
    *:rust-dev:*) ;;
    *) DEVENV_ACTIVE="''${DEVENV_ACTIVE:+''${DEVENV_ACTIVE}:}rust-dev" ;;
esac
export DEVENV_ACTIVE

deactivate() {
    if [ -n "''${_DEVENV_OLD_PATH+x}" ]; then
        export PATH="$_DEVENV_OLD_PATH"
        unset _DEVENV_OLD_PATH
    fi
    local _v
    for _v in ''${_DEVENV_SET_VARS:-} RUST_DEV ANDROID_DEV ESP_DEV WASM_DEV SIM_DEV GPU_DEV INITOS_DEV RADIO_DEV PYTHON_TOOLS_DEV; do
        unset "$_v" 2>/dev/null || true
    done
    unset _DEVENV_SET_VARS DEVENV_ACTIVE
    hash -r 2>/dev/null || true
    unset -f deactivate
}

hash -r 2>/dev/null || true
unset _devenv_self _devenv_dir _devenv_root _devenv_cache
unset -f _devenv_set_default _devenv_set _devenv_path_prepend _devenv_path_append
EOF
              chmod 0644 "$out/bin/activate"
              ln -s bin/activate "$out/activate"
            '';
          };

          python-tools = pkgs.symlinkJoin {
            name = "python-tools";
            paths = [
              (pkgs.python3.withPackages (ps: [ ps.pip ps.pytest ]))
            ];
            postBuild = ''
              cat > "$out/bin/activate" <<'EOF'
# Source this file (do not execute): . <devenv>/bin/activate
if [ -n "''${BASH_SOURCE:-}" ]; then
    _devenv_self="''${BASH_SOURCE[0]}"
elif [ -n "''${ZSH_VERSION:-}" ]; then
    _devenv_self="''${(%):-%x}"
else
    _devenv_self="$0"
fi
_devenv_dir="$(cd "$(dirname "$_devenv_self")" && pwd)"
case "$_devenv_dir" in
    */bin) _devenv_root="''${_devenv_dir%/bin}" ;;
    *) _devenv_root="$_devenv_dir" ;;
esac

if [ -z "''${_DEVENV_OLD_PATH+x}" ]; then
    _DEVENV_OLD_PATH="''${PATH:-}"
fi
_DEVENV_SET_VARS="''${_DEVENV_SET_VARS:-}"

_devenv_set() {
    export "$1=$2"
    case " ''${_DEVENV_SET_VARS:-} " in
        *" $1 "*) ;;
        *) _DEVENV_SET_VARS="''${_DEVENV_SET_VARS:+''${_DEVENV_SET_VARS} }$1" ;;
    esac
}
_devenv_path_prepend() {
    [ -d "$1" ] || return 0
    local _old="''${PATH:-}" _new="" _part _ifs="$IFS"
    IFS=:
    for _part in $_old; do
        [ -n "$_part" ] || continue
        [ "$_part" = "$1" ] && continue
        _new="''${_new:+''${_new}:}$_part"
    done
    IFS="$_ifs"
    export PATH="$1''${_new:+:''${_new}}"
}

_devenv_set PYTHON_TOOLS_DEV "$_devenv_root"
_devenv_path_prepend "$_devenv_root/bin"

case ":''${DEVENV_ACTIVE:-}:" in
    *:python-tools:*) ;;
    *) DEVENV_ACTIVE="''${DEVENV_ACTIVE:+''${DEVENV_ACTIVE}:}python-tools" ;;
esac
export DEVENV_ACTIVE

deactivate() {
    if [ -n "''${_DEVENV_OLD_PATH+x}" ]; then
        export PATH="$_DEVENV_OLD_PATH"
        unset _DEVENV_OLD_PATH
    fi
    local _v
    for _v in ''${_DEVENV_SET_VARS:-} RUST_DEV ANDROID_DEV ESP_DEV WASM_DEV SIM_DEV GPU_DEV INITOS_DEV RADIO_DEV PYTHON_TOOLS_DEV; do
        unset "$_v" 2>/dev/null || true
    done
    unset _DEVENV_SET_VARS DEVENV_ACTIVE
    hash -r 2>/dev/null || true
    unset -f deactivate
}

hash -r 2>/dev/null || true
unset _devenv_self _devenv_dir _devenv_root
unset -f _devenv_set _devenv_path_prepend
EOF
              chmod 0644 "$out/bin/activate"
              ln -s bin/activate "$out/activate"
            '';
          };
        in
        {
          default = rust-dev;
          inherit rust-dev rust-sdk zig cargo-zigbuild musl-toolchain python-tools;
        } // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
          inherit musl-aarch64-toolchain musl-armv7-toolchain;
        }
      );
    };
}
