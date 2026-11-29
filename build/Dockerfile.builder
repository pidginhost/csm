# CSM Builder Image -- Go + glibc + pre-compiled YARA-X static
# library + clang/libbpf for bpf2go-generated kernel programs.
# ARM64 is phase 2 of ROADMAP.md item 1.
#
# Base: AlmaLinux 8 (glibc 2.28). This is the oldest modern cPanel
# host we support — CloudLinux 8 / AlmaLinux 8 / RHEL 8 all ship
# glibc 2.28. A binary built here runs on every target distro we
# deploy to (glibc 2.28+ on EL8/EL9/Ubuntu 22.04/Ubuntu 24.04).
#
# Rationale for moving off Alpine+musl-static:
# The YARA-X 1.15.0 upgrade on 2026-04-16 put production into a
# deterministic SIGSEGV restart loop inside yrx_compiler_build. Root
# cause: fighting a musl-static + source-libunwind + Rust C-ABI
# combination that upstream YARA-X does not test. Moving to glibc-
# dynamic matches the toolchain upstream exercises and removes a
# whole class of link/runtime compatibility issues. See
# ROADMAP.md item 1 for the full decision record.
#
# Build:
#   docker build -f build/Dockerfile.builder -t csm/builder:glibc-2.28 .
#   docker tag csm/builder:glibc-2.28 csm/builder:latest

FROM almalinux:8@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342

# System development tooling. PowerTools (aka CRB on newer Alma)
# exposes dev packages that are not in the base repos.
#
# libcurl-devel is mandatory: `cargo install cargo-c` pulls in
# curl-sys, which tries pkg-config for system libcurl and falls
# back to vendoring curl 8.18.0 if missing. The vendored curl
# requires OpenSSL >= 3.0.0 but AlmaLinux 8 ships OpenSSL 1.1.1, so
# the fallback fails to compile. Providing libcurl-devel (which
# installs libcurl.pc pointing at the system libcurl-1.1.1 build)
# makes curl-sys use the system library and skip the fallback.
#
# libxml2-devel / libssh2-devel are installed pre-emptively for the
# same reason: other transitive Rust deps reach for them via
# pkg-config before vendoring. Cheap insurance.
# jq: test:production runs the CI script tests, which call it.
RUN dnf -y install dnf-plugins-core epel-release \
    && dnf config-manager --set-enabled powertools \
    && dnf -y install \
        gcc gcc-c++ make git curl tar xz which \
        pkgconf pkgconf-pkg-config \
        openssl openssl-devel \
        libcurl-devel libxml2-devel libssh2-devel \
        systemd-devel \
        zlib-devel \
        perl autoconf automake libtool \
        clang llvm libbpf libbpf-devel \
        elfutils-libelf-devel \
        pam-devel \
        jq \
    && dnf module reset -y php \
    && dnf module enable -y php:8.2 \
    && dnf -y install php-cli \
    && dnf clean all

# Go (GO_VERSION below) from the official tarball. Alma 8's repos track older
# Go; we want the exact version csm is developed against.
#
# We derive GOARCH from `uname -m` at build time rather than relying
# on buildx's TARGETARCH ARG. An earlier revision declared
# `ARG TARGETARCH=amd64` so the arm64 builder image pull could
# respect the buildx --platform flag; in practice the default
# survived even under --platform linux/arm64 (BuildKit's auto-
# injection for ARGs that already carry a default value is
# inconsistent across BuildKit versions), so the arm64 builder
# image was shipping amd64 Go. Detecting at runtime via uname is
# robust regardless of BuildKit quirks, matches the semantics
# whether the container runs natively or under QEMU emulation, and
# also Just Works under plain `docker build` without buildx.
#
# The digests come from https://go.dev/dl/?mode=json and change with
# GO_VERSION; a stale one fails the build instead of unpacking an unknown
# toolchain.
ENV GO_VERSION=1.27.4
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64)  GOARCH=amd64; \
                 GO_SHA256=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;; \
        aarch64) GOARCH=arm64; \
                 GO_SHA256=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;; \
        *) echo "unsupported build arch: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -fsSL -o /tmp/go.tar.gz "https://go.dev/dl/go${GO_VERSION}.linux-${GOARCH}.tar.gz"; \
    echo "${GO_SHA256}  /tmp/go.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/go.tar.gz -C /usr/local; \
    rm /tmp/go.tar.gz
ENV PATH=/usr/local/go/bin:$PATH
# The tarball defaults to GOTOOLCHAIN=auto, which would fetch a newer
# toolchain in every job whose go.mod outgrew this image. Fail instead.
ENV GOTOOLCHAIN=local

# Analysers the tagged lint and gosec jobs run, built with this image's Go
# so they read its export data. Keep the versions equal to
# Dockerfile.ci-tools.
ARG GOLANGCI_LINT_VERSION=v2.15.0
ARG GOSEC_VERSION=v2.30.1-0.20261026162949-ff25931a2edd
RUN GOBIN=/usr/local/bin go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT_VERSION} \
    && GOBIN=/usr/local/bin go install github.com/securego/gosec/v2/cmd/gosec@${GOSEC_VERSION} \
    && rm -rf /root/.cache/go-build /root/go/pkg/mod

# Rust toolchain via rustup. We install our own (not Alma's rust
# package) so we can pin a known-good version with rustup and
# programmatically add targets when arm64 cross-compilation lands.
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/local/go/bin:$PATH
# rustup-init is pinned by version and checksum; piping sh.rustup.rs
# into sh would run whatever that URL serves at build time.
ARG RUSTUP_VERSION=1.29.3
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64)  RUSTUP_TARGET=x86_64-unknown-linux-gnu; \
                 RUSTUP_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;; \
        aarch64) RUSTUP_TARGET=aarch64-unknown-linux-gnu; \
                 RUSTUP_SHA256=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;; \
        *) echo "unsupported build arch: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -fsSL -o /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${RUSTUP_TARGET}/rustup-init"; \
    echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c -; \
    chmod 0755 /tmp/rustup-init; \
    /tmp/rustup-init -y --default-toolchain stable --profile minimal; \
    rm /tmp/rustup-init

# cargo-c: builds Rust libraries as C-compatible .a + .h + .pc.
RUN cargo install cargo-c@0.10.26 --locked

# Compile YARA-X v1.24.0 static library, install to /usr/local. The
# --library-type=staticlib flag ensures cargo-c emits only the .a
# (not a .so) — we link YARA-X statically into the csm binary so
# there is no external YARA-X dependency at deploy time. The csm
# binary itself still links glibc dynamically (see the build job
# ldflags: -linkmode external without -extldflags '-static').
# Keep this branch in lockstep with the yara-x/go module version in
# go.mod — the Go bindings reference C symbols (e.g.
# yrx_scanner_fast_scan added in 1.17) that must exist in the
# linked static lib.
RUN git clone --depth 1 --branch v1.24.0 \
        https://github.com/VirusTotal/yara-x.git /tmp/yara-x \
    && cd /tmp/yara-x \
    && cargo cinstall -p yara-x-capi --release \
        --library-type=staticlib --prefix=/usr/local \
    && rm -rf /tmp/yara-x /root/.cargo/registry /root/.cargo/git

# pkg-config on RHEL/Alma does NOT include /usr/local/lib/pkgconfig
# in its default search path (unlike Alpine). Export PKG_CONFIG_PATH
# so both the sanity check below and the downstream build:linux-amd64
# CI job find yara_x_capi.pc. Covers both common install locations
# (lib and lib64) in case cargo-c's target choice drifts.
ENV PKG_CONFIG_PATH=/usr/local/lib/pkgconfig:/usr/local/lib64/pkgconfig

# Sanity-check: yara_x_capi.pc is reachable and links cleanly. If
# this ever starts failing again, a quick `find /usr/local -name
# 'yara_x_capi.pc'` locates the install path cargo-c chose on the
# builder host.
RUN pkg-config --libs --static yara_x_capi

WORKDIR /workspace
