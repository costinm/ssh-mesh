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

# Build all workspace runtime binaries in one dependency-sharing invocation.
RUN RUSTFLAGS="-C target-feature=+crt-static" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    cargo build --locked --target x86_64-unknown-linux-musl --release --workspace --bins

RUN mkdir -p /staging/opt/ssh-mesh/bin /staging/opt/ssh-mesh/share/mesh-init/defaults /staging/etc/ssl/certs /staging/home/system/etc/mesh-init && \
    for bin in mesh-init ssh-mesh mesh mesh-schema h2t meshkeys mesh9p sftp-server ssh-config; do \
        cp "/src/target/x86_64-unknown-linux-musl/release/$bin" "/staging/opt/ssh-mesh/bin/$bin"; \
    done && \
    cp -r /src/crates/mesh-init/defaults/. /staging/opt/ssh-mesh/share/mesh-init/defaults/ && \
    cp /src/crates/mesh-init/defaults/ssh-mesh.toml /staging/home/system/etc/mesh-init/ssh-mesh.toml && \
    for app in ssh-mesh mesh-init mesh; do \
        if [ -d "/src/crates/$app/resources" ]; then \
            mkdir -p "/staging/opt/ssh-mesh/share/mesh/schemas/$app/1"; \
            for schema in tools.json schema.json; do \
                if [ -f "/src/crates/$app/resources/$schema" ]; then \
                    cp "/src/crates/$app/resources/$schema" "/staging/opt/ssh-mesh/share/mesh/schemas/$app/1/$schema"; \
                fi; \
            done; \
        fi; \
    done && \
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
