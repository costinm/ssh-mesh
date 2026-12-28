# Build static Linux binaries for the standalone container image. Android
# artifacts belong to the DMesh build and are intentionally not built here.
FROM rust:1-slim-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    linux-libc-dev \
    musl-tools \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sfn /usr/include/linux /usr/include/x86_64-linux-musl/linux \
    && ln -sfn /usr/include/asm-generic /usr/include/x86_64-linux-musl/asm-generic \
    && ln -sfn /usr/include/x86_64-linux-gnu/asm /usr/include/x86_64-linux-musl/asm
RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Build all workspace runtime binaries and companion CLI tools from Cargo deps.
RUN RUSTFLAGS="-C target-feature=+crt-static" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --locked --target x86_64-unknown-linux-musl --release --workspace --bins \
    && RUSTFLAGS="-C target-feature=+crt-static" \
       CC_x86_64_unknown_linux_musl=musl-gcc \
       CARGO_PROFILE_RELEASE_DEBUG=0 \
       CARGO_PROFILE_RELEASE_STRIP=symbols \
       cargo build --locked --target x86_64-unknown-linux-musl --release \
         -p fval-gen -p micro-cel -p nix-composefs -p cfs-oci --bins

COPY bin ./bin
COPY proto ./proto
COPY scripts/build.sh ./scripts/build.sh

RUN set -eu; \
    ./scripts/build.sh dist /staging/opt/ssh-mesh && \
    for p in /staging/opt/ssh-mesh/bin/*; do \
        case "$p" in *.sh) continue ;; esac; \
        [ -x "$p" ] || { echo "ERROR: missing executable $p" >&2; exit 1; }; \
        readelf -h "$p" >/dev/null; \
        if readelf -lW "$p" | grep -F INTERP >/dev/null; then \
            echo "ERROR: $p has PT_INTERP (dynamic loader)" >&2; exit 1; \
        fi; \
        if readelf -dW "$p" | grep -F '(NEEDED)' >/dev/null; then \
            echo "ERROR: $p has DT_NEEDED dependencies" >&2; exit 1; \
        fi; \
        if readelf -SW "$p" | grep -E '[[:space:]]\.(symtab|debug_)' >/dev/null; then \
            echo "ERROR: $p is not stripped" >&2; exit 1; \
        fi; \
    done && \
    mkdir -p /staging/etc/ssl/certs /staging/home/admin/etc/mesh-init && \
    cp /staging/opt/ssh-mesh/share/mesh-init/defaults/ssh-mesh.toml /staging/home/admin/etc/mesh-init/ssh-mesh.toml && \
    cp /etc/ssl/certs/ca-certificates.crt /staging/etc/ssl/certs/ca-certificates.crt

# Assemble a stable /opt layout once so the scratch and diagnostic images use
# identical binaries and canonical mesh-init defaults.
FROM scratch AS runtime-root
COPY --from=build /staging /

FROM runtime-root AS scratch
ENV PATH=/opt/ssh-mesh/bin
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
EXPOSE 15022 8080
ENTRYPOINT ["/opt/ssh-mesh/bin/mesh-init"]

# A diagnostics-friendly variant for ordinary Docker/Podman use. It has the
# same rootfs payload and supervisor entrypoint as the scratch target.
FROM nicolaka/netshoot AS netshoot
COPY --from=runtime-root /opt /opt
COPY --from=runtime-root /home /home
ENV PATH=/opt/ssh-mesh/bin:${PATH}
EXPOSE 15022 8080
ENTRYPOINT ["/opt/ssh-mesh/bin/mesh-init"]
