# syntax=docker/dockerfile:1.7
# REQ: OPS-001 — multi-arch image: FROM scratch + one static musl binary + a compact zoneinfo, running
# as 65532:65532 (spec/08 §2). There is no CA bundle: every TLS client verifies against the Mozilla
# roots compiled in with webpki-roots, and none reads the system store (NFR-001, ADR-168). The
# build stage runs on the build host's platform and cross-compiles with cargo-zigbuild, so
# arm64/armv7 images never compile under QEMU.
#
#   docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 -t wrendns:dev .
#   docker buildx build --load -t wrendns:dev .                       # host arch only
#   docker buildx build --build-arg PROFILE=bench-fast --load -t wrendns:dev .   # quick local build

ARG RUST_VERSION=1.99.0
ARG NODE_VERSION=24

# REQ: API-005 — the web UI is built once (it's platform-independent) and embedded in the
# binary (ADR-009). No Node in the final image.
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-bookworm-slim AS ui-deps
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
# The help glossary (API-011) is shared with the site and imported from docs/help/.
COPY docs/help/topics.json /docs/help/topics.json

FROM ui-deps AS ui
RUN npm run build

# REQ: DSC-918 (T31.11c; ADR-1118 note (e)) - the CMDB companion's pages, the UI's second entry,
# under their own 256 KiB budget (`npm run build:cmdb` fails over it). Their own stage: the node's
# image never waits for it and a failure here cannot break it.
FROM ui-deps AS ui-cmdb
RUN npm run build:cmdb

# REQ: NFR-005, NFR-001 (T39.4, ADR-1075) — the dependency layer's input: a copy of the workspace
# that keeps only what decides how the dependencies build (the manifests, the lock file, the
# toolchain pin and `.cargo/`) and gives every crate an empty source file in place of its code.
# Cargo needs the targets a manifest names to exist before it will resolve anything, so the stubs
# cover what the manifests declare: `src/lib.rs`, `src/main.rs`, `build.rs` and each `[[bench]]`.
# The `build` stage copies this result, and BuildKit keys that copy on the files it holds, so a
# change to the workspace's own sources leaves the dependency layer's key alone.
FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-slim-bookworm AS skeleton
COPY . /ctx
# REQ: NFR-005, NFR-001 (T39.4, ADR-1075) - CI passes DEPS_DATE_EPOCH: the commit time of the last
# change to the dependency inputs (deploy/image/deps-epoch.sh), so the layer's stamp, and with it
# the layer, stays the same across commits that change only the workspace's sources. Without it
# (a local build, the nightly reproducible job) the dependency layer takes SOURCE_DATE_EPOCH, and
# with neither the C code takes the clock, as before.
ARG DEPS_DATE_EPOCH
ARG SOURCE_DATE_EPOCH
RUN set -eu; cd /ctx; mkdir /skel; \
    cp Cargo.toml Cargo.lock rust-toolchain.toml /skel/; \
    if [ -d .cargo ]; then cp -r .cargo /skel/.cargo; fi; \
    for m in crates/*/Cargo.toml; do \
      d="$(dirname "$m")"; mkdir -p "/skel/$d/src"; cp "$m" "/skel/$m"; \
      if [ -f "$d/src/lib.rs" ]; then : > "/skel/$d/src/lib.rs"; fi; \
      if [ -f "$d/src/main.rs" ]; then echo 'fn main() {}' > "/skel/$d/src/main.rs"; fi; \
      if [ -f "$d/build.rs" ]; then echo 'fn main() {}' > "/skel/$d/build.rs"; fi; \
      for b in $(awk '/^\[\[bench\]\]/ {f=1; next} /^\[/ {f=0} f && /^name *=/ {gsub(/"/, "", $3); print $3}' "$m"); do \
        mkdir -p "/skel/$d/benches"; echo 'fn main() {}' > "/skel/$d/benches/$b.rs"; \
      done; \
    done; \
    ls /skel/crates > /skel/crates.list; \
    # REQ: NFR-005, NFR-001 (T39.4, ADR-1075) - the stamp the dependency layer compiles its C code
    # with, carried into the layer as a file: BuildKit keys the layer on the files it copies, not
    # on build arguments, so a stamp that stays the same keeps the layer cached.
    printf '%s\n' "${DEPS_DATE_EPOCH:-${SOURCE_DATE_EPOCH:-}}" > /skel/deps-epoch

# The cross-compiling toolchain (zig, cargo-zigbuild, cargo-auditable, the Rust target) and the
# image's zoneinfo, shared by the node's `build` stage and the companion's `companion-build`
# stage. Nothing of either program is compiled here.
FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-slim-bookworm AS toolchain
ARG TARGETARCH
ARG TARGETVARIANT
ARG ZIG_VERSION=0.15.2
ARG ZIGBUILD_VERSION=0.23.4
# REQ: NFR-005 (T10.10) — release binaries carry their dependency list (`cargo audit bin`,
# syft and other scanners read it).
ARG AUDITABLE_VERSION=0.7.7

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl xz-utils tzdata \
 && rm -rf /var/lib/apt/lists/*

# Pinned toolchain downloads, checksum-verified (supply chain: spec/08 §7).
RUN set -eu; \
    case "$(uname -m)" in \
      x86_64)  zig_sha=02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239 ;; \
      aarch64) zig_sha=958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f ;; \
      *) echo "unsupported build host $(uname -m)"; exit 1 ;; \
    esac; \
    curl -fsSLo /tmp/zig.tar.xz "https://ziglang.org/download/${ZIG_VERSION}/zig-$(uname -m)-linux-${ZIG_VERSION}.tar.xz"; \
    echo "${zig_sha}  /tmp/zig.tar.xz" | sha256sum -c -; \
    mkdir /opt/zig && tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1 && rm /tmp/zig.tar.xz; \
    if [ "$(uname -m)" = x86_64 ]; then \
      curl -fsSLo /tmp/zb.tar.xz "https://github.com/rust-cross/cargo-zigbuild/releases/download/v${ZIGBUILD_VERSION}/cargo-zigbuild-x86_64-unknown-linux-musl.tar.xz"; \
      echo "9e3cf73485edbd45905c8aadbc0fdf869c7ddc3848f0c898229f2680db52e44b  /tmp/zb.tar.xz" | sha256sum -c -; \
      tar -xJf /tmp/zb.tar.xz -C /usr/local/cargo/bin --strip-components=1 \
        cargo-zigbuild-x86_64-unknown-linux-musl/cargo-zigbuild && rm /tmp/zb.tar.xz; \
      curl -fsSLo /tmp/ca.tar.xz "https://github.com/rust-secure-code/cargo-auditable/releases/download/v${AUDITABLE_VERSION}/cargo-auditable-x86_64-unknown-linux-musl.tar.xz"; \
      echo "7676443367c5e33d9fb22acef63cccb5e9202de12dae1b0579995eb3e2bc7a18  /tmp/ca.tar.xz" | sha256sum -c -; \
      mkdir /tmp/ca && tar -xJf /tmp/ca.tar.xz -C /tmp/ca && rm /tmp/ca.tar.xz; \
      find /tmp/ca -type f -name cargo-auditable -exec install -m 755 {} /usr/local/cargo/bin/ \; ; \
      rm -rf /tmp/ca; \
    else \
      cargo install --locked cargo-zigbuild --version "${ZIGBUILD_VERSION}"; \
      cargo install --locked cargo-auditable --version "${AUDITABLE_VERSION}"; \
    fi; \
    cargo auditable --version
ENV PATH="/opt/zig:${PATH}"

RUN case "${TARGETARCH}${TARGETVARIANT}" in \
      amd64)  echo x86_64-unknown-linux-musl ;; \
      arm64)  echo aarch64-unknown-linux-musl ;; \
      armv7)  echo armv7-unknown-linux-musleabihf ;; \
      *) echo "unsupported target ${TARGETARCH}${TARGETVARIANT}" >&2; exit 1 ;; \
    esac > /rust-target \
 && rustup target add "$(cat /rust-target)" \
 && rustup component add llvm-tools

# REQ: NFR-001 (ADR-169) — the image's zoneinfo is built from the package's own tzdata.zi: one copy
# of the database, each name a hard link to one file, about 0.2 MiB smaller compressed than the
# distribution's three trees (the main directory, `posix/`, and `right/`). It is `-b fat` on
# purpose: `zic -b slim` is smaller still, but jiff (the reader) refuses one of its files
# (America/Ojinaga, tzdata 2025b), and a schedule in that zone would fail. The build fails if any
# zone name the distribution's directory has (apart from the host's own `localtime` and
# `posixrules`, and the `posix/` and `right/` trees) is missing from it.
# crates/wrendns-config/tests/zoneinfo.rs builds the same way and checks that jiff reads every
# file and agrees with the distribution's offsets.
RUN set -eu; \
    zic -b fat -d /zoneinfo /usr/share/zoneinfo/tzdata.zi; \
    cd /usr/share/zoneinfo; \
    for f in $(find . \( -path ./posix -o -path ./right \) -prune -o \( -type f -o -type l \) -print | sed 's|^\./||'); do \
      case "$f" in localtime|posixrules|posix/*|right/*) continue ;; esac; \
      if [ "$(head -c4 "$f" 2>/dev/null || true)" = TZif ] && [ ! -e "/zoneinfo/$f" ]; then \
        echo "the built zoneinfo lacks $f" >&2; exit 1; \
      fi; \
    done; \
    test "$(find /zoneinfo -type f | wc -l)" -gt 300

WORKDIR /src

FROM toolchain AS build
ARG TARGETARCH
ARG TARGETVARIANT
ARG PROFILE=release
# Cargo features for a test image (deploy/cluster3 builds with `e2e`, which lets its fake source
# stand in for the category lists' hosts). Empty for every shipped image.
ARG CARGO_FEATURES=
# REQ: NFR-005, NFR-001 (T39.4, ADR-1075) — the dependency layer. Everything the crates.io
# dependencies compile from (the manifests, Cargo.lock, the toolchain pin, `.cargo/`) is in the
# skeleton; the workspace's own crates are empty stubs. Cargo builds the whole dependency graph
# with the same profile, target and features as the final step below, and the result stays in this
# layer (`/deps-target`), so a change to a source file under crates/ reuses it and only the
# workspace's crates compile afterwards. Nothing here changes the shipped bytes: the dependencies
# compile with the same flags, from the same paths (`/src/target`, the registry), as they did in
# the one-step build, and the stubs' own artifacts are deleted before the layer ends, so cargo
# rebuilds every workspace crate from the real sources. The two `export` lines and the `cargo`
# command match the final step's; keep them in step.
COPY --from=skeleton /skel/ /src/
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    set -eu; t="$(cat /rust-target)"; \
    up="$(echo "${PROFILE}" | tr 'a-z-' 'A-Z_')"; \
    export "CARGO_PROFILE_${up}_STRIP=none" "CARGO_PROFILE_${up}_DEBUG=line-tables-only"; \
    # The C code in the dependencies (mimalloc, zstd) takes its `__DATE__`/`__TIME__` from here.
    e="$(cat /src/deps-epoch)"; if [ -n "$e" ]; then export SOURCE_DATE_EPOCH="$e"; fi; \
    cargo auditable zigbuild --locked --profile "${PROFILE}" -p wrendns --target "$t" ${CARGO_FEATURES:+--features "$CARGO_FEATURES"}; \
    # Drop what the stubs produced: fingerprints, outputs and build-script results of every
    # workspace crate (hyphenated and underscored names), and the stub binary itself.
    for c in $(cat /src/crates.list); do \
      u="$(echo "$c" | tr - _)"; \
      find /src/target -mindepth 2 -maxdepth 5 \( -name "$c-*" -o -name "$u-*" -o -name "lib$u-*" -o -name "lib$u.*" \) -prune -exec rm -rf {} +; \
    done; \
    rm -f "target/$t/${PROFILE}/wrendns" "target/$t/${PROFILE}/wrendns.d"; \
    mv /src/target /deps-target

# REQ: OPS-004 (ADR-046) — the build identity CI stamps into every architecture alike.
# Empty: build.rs stamps the crate version with `-dev` (ADR-948, T21.6).
ARG WRENDNS_BUILD_VERSION=
ARG WRENDNS_BUILD_COMMIT=
ARG WRENDNS_BUILD_DATE=
ARG WRENDNS_BUILD_CHANNEL=dev
# The cargo target cache is shared by every build of this architecture on a host, and cargo
# trusts it by file time; a checkout that must not reuse another checkout's output (a worktree
# building older code) names its own cache, e.g. --build-arg BUILD_CACHE_SCOPE=-bundle.
ARG BUILD_CACHE_SCOPE=
# REQ: NFR-005 (T10.10) — reproducible builds: C code compiled into the binary (mimalloc,
# zstd) takes `__DATE__`/`__TIME__` from this instead of the clock (CI passes the commit's
# time); BuildKit stamps the image layers with it too. Unset, a local build uses the clock.
# Declared after the dependency layer on purpose (T39.4): an argument declared before a RUN is part
# of its cache key, and that layer takes its own stamp from /src/deps-epoch (skeleton stage).
ARG SOURCE_DATE_EPOCH
COPY . .
COPY --from=ui /ui/dist /src/ui/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=wrendns-target-${TARGETARCH}${TARGETVARIANT}${BUILD_CACHE_SCOPE},sharing=locked \
    set -eu; t="$(cat /rust-target)"; \
    mkdir -p /out/usr/local/bin /out/var/lib/wrendns /out/etc/wrendns /out/usr/share /debug; \
    # REQ: NFR-005, NFR-001 (T39.4, ADR-1075) — a cold target cache (a fresh runner, a new scope)
    # starts from the compiled dependencies in the layer above; a warm one is used as it is.
    if [ ! -d "target/$t/${PROFILE}" ]; then cp -a /deps-target/. target/; fi; \
    # REQ: OPS-013 (ADR-164) — link once with symbols and line tables, then split that one output:
    # the shipped binary is the stripped copy (what `strip = true` made before: the symbol table
    # and debug sections are gone, the dependency data stays; the line tables shift the layout by
    # 0.015%, benchmarked in ADR-164), and
    # `/debug/wrendns.debug` is the rest, matched to it by debuglink (name and CRC). It stays out
    # of `/out`, which the image copies whole: it is only a release asset (the `bin` target), so a
    # stack from a stripped binary can be read afterwards.
    up="$(echo "${PROFILE}" | tr 'a-z-' 'A-Z_')"; \
    export "CARGO_PROFILE_${up}_STRIP=none" "CARGO_PROFILE_${up}_DEBUG=line-tables-only"; \
    cargo auditable zigbuild --locked --profile "${PROFILE}" -p wrendns --target "$t" ${CARGO_FEATURES:+--features "$CARGO_FEATURES"}; \
    oc="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"; \
    "$oc" --only-keep-debug "target/$t/${PROFILE}/wrendns" /debug/wrendns.debug; \
    "$oc" --strip-all --keep-section=.dep-v0 --add-gnu-debuglink=/debug/wrendns.debug \
      "target/$t/${PROFILE}/wrendns" /out/usr/local/bin/wrendns; \
    # REQ: OPS-004 (ADR-1028) — the old command name stays in the image for this release: a Compose
    # healthcheck written for it (`/usr/local/bin/<old name> health`) still passes.
    ln -s wrendns /out/usr/local/bin/telltale; : rebrand:keep; \
    cp -a /zoneinfo /out/usr/share/zoneinfo; \
    printf 'root:x:0:0:root:/:/sbin/nologin\nwrendns:x:65532:65532:wrendns:/var/lib/wrendns:/sbin/nologin\n' > /out/etc/passwd; \
    printf 'root:x:0:\nwrendns:x:65532:\n' > /out/etc/group; \
    # The data directory belongs to the image's user. Owned here, because `COPY --from` keeps
    # ownership; a later `COPY --chown` of the empty directory left it owned by root.
    chown 65532:65532 /out/var/lib/wrendns

# REQ: OPS-004 — just the static binary, for release assets and native installs:
#   docker buildx build --platform linux/arm64 --target bin --output type=local,dest=out .
FROM scratch AS bin
COPY --from=build /out/usr/local/bin/wrendns /wrendns
COPY --from=build /debug/wrendns.debug /wrendns.debug

# REQ: DSC-918, DSC-920 (T31.11c; ADR-1118 point 9) - the CMDB companion is its own program with
# its own stages, so a companion failure cannot break the node's image or its `bin` target: it
# starts from the shared toolchain, has its own dependency layer (built from the same skeleton with
# `-p wrendns-cmdb`) and its own target cache, and nothing of the node's stages depends on it.
# Built with the node's flags but none of its features: the companion has none, and its
# development-only sign-in is a feature a release build must not have.
#   docker buildx build --target companion --load -t wrendns-cmdb:dev .
#   docker buildx build --platform linux/arm64 --target companion-bin --output type=local,dest=out .
FROM toolchain AS companion-build
ARG TARGETARCH
ARG TARGETVARIANT
ARG PROFILE=release
COPY --from=skeleton /skel/ /src/
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    set -eu; t="$(cat /rust-target)"; \
    up="$(echo "${PROFILE}" | tr 'a-z-' 'A-Z_')"; \
    export "CARGO_PROFILE_${up}_STRIP=none" "CARGO_PROFILE_${up}_DEBUG=line-tables-only"; \
    e="$(cat /src/deps-epoch)"; if [ -n "$e" ]; then export SOURCE_DATE_EPOCH="$e"; fi; \
    cargo auditable zigbuild --locked --profile "${PROFILE}" -p wrendns-cmdb --target "$t"; \
    for c in $(cat /src/crates.list); do \
      u="$(echo "$c" | tr - _)"; \
      find /src/target -mindepth 2 -maxdepth 5 \( -name "$c-*" -o -name "$u-*" -o -name "lib$u-*" -o -name "lib$u.*" \) -prune -exec rm -rf {} +; \
    done; \
    rm -f "target/$t/${PROFILE}/wrendns-cmdb" "target/$t/${PROFILE}/wrendns-cmdb.d"; \
    mv /src/target /deps-target
ARG BUILD_CACHE_SCOPE=
ARG SOURCE_DATE_EPOCH
COPY . .
COPY --from=ui-cmdb /ui/dist-cmdb /src/ui/dist-cmdb
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=wrendns-cmdb-target-${TARGETARCH}${TARGETVARIANT}${BUILD_CACHE_SCOPE},sharing=locked \
    set -eu; t="$(cat /rust-target)"; \
    mkdir -p /out/usr/local/bin /out/var/lib/wrendns-cmdb /out/etc /debug; \
    if [ ! -d "target/$t/${PROFILE}" ]; then cp -a /deps-target/. target/; fi; \
    up="$(echo "${PROFILE}" | tr 'a-z-' 'A-Z_')"; \
    export "CARGO_PROFILE_${up}_STRIP=none" "CARGO_PROFILE_${up}_DEBUG=line-tables-only"; \
    cargo auditable zigbuild --locked --profile "${PROFILE}" -p wrendns-cmdb --target "$t"; \
    oc="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"; \
    "$oc" --only-keep-debug "target/$t/${PROFILE}/wrendns-cmdb" /debug/wrendns-cmdb.debug; \
    "$oc" --strip-all --keep-section=.dep-v0 --add-gnu-debuglink=/debug/wrendns-cmdb.debug \
      "target/$t/${PROFILE}/wrendns-cmdb" /out/usr/local/bin/wrendns-cmdb; \
    printf 'root:x:0:0:root:/:/sbin/nologin\nwrendns:x:65532:65532:wrendns:/var/lib/wrendns-cmdb:/sbin/nologin\n' > /out/etc/passwd; \
    printf 'root:x:0:\nwrendns:x:65532:\n' > /out/etc/group; \
    chown 65532:65532 /out/var/lib/wrendns-cmdb

# REQ: DSC-918 (T31.11c) - the companion's static binary and its debug file, for the release
# assets (`wrendns-cmdb-<arch>-linux`, covered by SHA256SUMS) and `install.sh --with-cmdb`.
FROM scratch AS companion-bin
COPY --from=companion-build /out/usr/local/bin/wrendns-cmdb /wrendns-cmdb
COPY --from=companion-build /debug/wrendns-cmdb.debug /wrendns-cmdb.debug

# REQ: DSC-918, DSC-920 (T31.11c) - the CMDB companion's image: the one static binary, the 65532
# user and its data directory, nothing else (no DNS ports, no zoneinfo). Its own size gate
# (deploy/image/size.py --image companion, 12 MiB compressed per architecture). Inside the
# container it listens on every address at 8090 (WRENDNS_CMDB_LISTEN; the binary's own default
# stays 127.0.0.1:8090), so a published port, a Service and a probe reach it; its API answers
# nothing without a sign-in. The node's image stays the last stage, so a plain build still
# produces the node's image.
FROM scratch AS companion
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="WrenDNS CMDB companion" \
      org.opencontainers.image.description="The WrenDNS CMDB companion: observations in, configuration items out." \
      org.opencontainers.image.source="https://github.com/nbacheller/wrendns" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=companion-build /out/ /
ENV WRENDNS_INSTALL=container \
    WRENDNS_CMDB_LISTEN=0.0.0.0:8090
USER 65532:65532
# The only writable path (the store and its backups); a read-only root filesystem works as for the node.
VOLUME ["/var/lib/wrendns-cmdb"]
EXPOSE 8090/tcp
# `wrendns-cmdb health` GETs /healthz on the listener above (no curl in a scratch image). With the
# companion's own TLS (WRENDNS_CMDB_TLS_CERT and WRENDNS_CMDB_TLS_KEY, PEM files mounted read-only;
# T31.24) the listener is HTTPS only and the probe asks https://, accepting only that certificate.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/wrendns-cmdb", "health"]
ENTRYPOINT ["/usr/local/bin/wrendns-cmdb"]
CMD ["serve"]

FROM scratch
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="WrenDNS" \
      org.opencontainers.image.description="See every question. Answer on your terms. A filtering, encrypted, observable, clustered DNS resolver." \
      org.opencontainers.image.source="https://github.com/nbacheller/wrendns" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /out/ /
# REQ: OPS-004 (ADR-046) — containers update by pulling a new image.
ENV WRENDNS_INSTALL=container
USER 65532:65532
# The only writable path; run with a read-only root filesystem (spec/08 §2).
VOLUME ["/var/lib/wrendns"]
EXPOSE 53/udp 53/tcp 8053/tcp 9153/tcp
ENTRYPOINT ["/usr/local/bin/wrendns"]
CMD ["run"]
