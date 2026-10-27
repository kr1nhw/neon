### Stripped offline build-tools image (HCE 2.0 base).
###
### Only what's needed to BUILD the neon storage image (./Dockerfile):
###   - system libs + clang/llvm/lld (yum, internal HCE mirror via hce.repo)
###   - rust toolchain + cargo-auditable + cargo-chef (internal rust mirror)
###   - protoc 25.1 (fetched from the internal artifactory at build time)
###   - static ICU 67.1 (pre-fetched into 3rd/, COPY'd in and built; PG is built --with-icu)
###
### Stripped (CI/test/deploy only, not needed to build storage):
###   pgcopydb, sql_exporter, s5cmd, node, docker-cli, awscli,
###   lcov + CPAN, pyenv + python + pip, mold (-> lld), cargo hakari/deny/hack/nextest/diesel_cli.
###
### All network goes through INTERNAL mirrors/artifactory; ICU is pre-fetched into
### 3rd/ and COPY'd in, protoc is fetched from the internal artifactory at build
### time, so the docker build itself needs no public-internet access.
###
### Build (context = repo root):
###   docker build -f .build_config/lakebase-neon/build-tools.Dockerfile -t build-tools:hce .
### Then build storage with:
###   --build-arg REPOSITORY=<your-registry> --build-arg IMAGE=build-tools --build-arg TAG=hce
### (mold is gone; storage RUSTFLAGS already use -fuse-ld=lld.)

# HCE 2.0 base image (same base as compute-node.Dockerfile's build-deps layer).
# HCE is RPM/yum-based, so runtime libs come from the internal HCE yum repo
# (.build_config/lakebase-neon/hce.repo) instead of apt. The Debian-specific ARGs
# (DEBIAN_VERSION, APT_BASE_URL, APT_LLVM_URL, pinned bookworm/bullseye digests)
# are dropped. RUSTUP_DIST_SERVER / RUSTUP_UPDATE_ROOT / CARGO_REGISTRY_URL stay
# as optional --build-arg override hooks (the RUNs currently hardcode the internal
# rust/crates mirrors, matching the rest of the lakebase builds).
ARG RUSTUP_DIST_SERVER=https://internal-rust
ARG RUSTUP_UPDATE_ROOT=https://internal-rust/rustup
ARG CARGO_REGISTRY_URL=sparse+https://internal-rust/crates/
# Multi-arch: HCE_BASE_IMAGE is the full image ref (arch-specific), passed by
# build.sh. Default keeps the previous x86 build.
ARG HCE_BASE_IMAGE=registry-cbu.huawei.com/hce_docker/hce_x86_64:2.0.2607.1

FROM ${HCE_BASE_IMAGE} AS build_tools

ARG RUSTUP_DIST_SERVER
ARG RUSTUP_UPDATE_ROOT
ARG CARGO_REGISTRY_URL

# Internal HCE yum repo (mirrors.tools.huawei.com). Kept for any later yum install
# in child stages that inherit build_tools (pg-build/plan/build in ./Dockerfile).
COPY .build_config/lakebase-neon/hce.repo /etc/yum.repos.d/hce.repo

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# nonroot user (storage build runs as nonroot)
RUN useradd -ms /bin/bash nonroot -b /home

# --- yum: install system libs + clang/llvm/lld from the internal HCE mirror.
# Package names map Debian *-dev -> HCE/openEuler *-devel; build-essential ->
# gcc/gcc-c++/make; netcat-openbsd -> nmap-ncat; openssh-client -> openssh-clients;
# clang -> clang-devel (pulls the clang binary + libclang.so for any bindgen).
# xxhash-devel/parallel/lld are not in HCE's slim base/updates; lld is tried
# from the openEuler everything repo, and if not found, falls back to rust-lld
# (bundled in rustup's llvm-tools component, symlinked as ld.lld below).
# xxhash-devel and parallel are not needed for the storage build → dropped.
# --allowerasing/--nobest tolerate version/availability quirks (same as compute-node).
RUN yum makecache && \
    yum install -y --allowerasing --nobest \
        autoconf \
        automake \
        bison \
        gcc \
        gcc-c++ \
        make \
        ca-certificates \
        cmake \
        curl \
        flex \
        gdb \
        git \
        gnupg2 \
        gzip \
        jq \
        bzip2-devel \
        libcurl-devel \
        libffi-devel \
        xz-devel \
        ncurses-devel \
        postgresql-devel \
        postgresql-libs \
        readline-devel \
        libseccomp-devel \
        sqlite-devel \
        openssl-devel \
        libstdc++-devel \
        libtool \
        libxml2-devel \
        xmlsec1-devel \
        lsof \
        nmap-ncat \
        net-tools \
        openssh-clients \
        pkgconfig \
        patch \
        diffutils \
        sudo \
        unzip \
        wget \
        xz \
        zlib-devel \
        zstd \
        clang-devel \
        llvm \
    && (yum install -y --allowerasing --nobest --enablerepo=oe-everything --enablerepo=oe-epol lld \
        || echo "WARN: lld not in HCE/oe repos; will use rust-lld from llvm-tools instead") \
    && yum clean all && rm -rf /var/cache/yum /tmp/* /var/tmp/* && \
    # Ensure unversioned clang/lld symlinks exist (no-op if the packages already
    # provide them; strips a -<ver> suffix like /usr/bin/clang-14 -> /usr/bin/clang).
    for f in /usr/bin/clang* /usr/bin/llvm* /usr/bin/lld /usr/bin/ld.lld; do \
        [ -e "$f" ] || continue; \
        case "$f" in *-[0-9]*) ln -sf "$f" "${f%-*}" ;; esac; \
    done; true

# --- protoc 25.1 (GitHub artifact, pre-fetched into 3rd/build-tools/) ---
# Source: https://github.com/protocolbuffers/protobuf/releases/download/v25.1/protoc-25.1-linux-<arch>.zip
# Place the zip for your arch at 3rd/build-tools/protoc-25.1.zip before building.
ENV PROTOC_VERSION=25.1
RUN curl -fsSLk "https://cmc.cloudartifact.szv.dragon.tools.huawei.com/artifactory/opensource_general/protobuf/v${PROTOC_VERSION}/package/protoc-${PROTOC_VERSION}-linux-$(uname -m | sed 's/aarch64/aarch_64/g').zip" -o "protoc.zip" \
    && unzip -q protoc.zip -d protoc \
    && mv protoc/bin/protoc /usr/local/bin/protoc \
    && mv protoc/include/google /usr/local/include/google \
    && rm -rf protoc.zip protoc

# --- static ICU 67.1 (GitHub artifact, pre-fetched into 3rd/build-tools/) ---
# PG is built --with-icu (Makefile gates it on /home/nonroot/.docker_build existing),
# using the static ICU built here at /usr/local/icu. Source:
# https://github.com/unicode-org/icu/releases/download/release-67-1/icu4c-67_1-src.tgz
# Place at 3rd/build-tools/icu4c-67_1-src.tgz (sha256 94a80cd6f251a53bd2a997f6f1b5ac6653fe791dfab66e1eb0227740fb86d5dc).
ENV ICU_VERSION=67.1
ENV ICU_PREFIX=/usr/local/icu
COPY 3rd/icu4c-67_1-src.tgz /tmp/libicu-67.1.tgz
RUN echo "94a80cd6f251a53bd2a997f6f1b5ac6653fe791dfab66e1eb0227740fb86d5dc /tmp/libicu-67.1.tgz" | sha256sum --check && \
    mkdir -p /tmp/icu && cd /tmp/icu && tar -xzf /tmp/libicu-67.1.tgz && \
    cd icu/source && \
    ./configure --prefix=${ICU_PREFIX} --enable-static --enable-shared=no CXXFLAGS="-fPIC" CFLAGS="-fPIC" && \
    make -j "$(nproc)" && make install && \
    cd / && rm -rf /tmp/icu /tmp/libicu-67.1.tgz

# sudo (some make steps may use it; docker group dropped since docker-cli is stripped).
# HCE/openEuler has no `sudo` group by default (admin group is `wheel`), so create
# the `sudo` group first to keep the existing sudoers rule working.
RUN groupadd -f sudo && \
    usermod -aG sudo nonroot && \
    echo '%sudo ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers

# Marker file: Makefile enables PG --with-icu only when /home/nonroot/.docker_build exists.
RUN touch /home/nonroot/.docker_build && chown nonroot:nonroot /home/nonroot/.docker_build

USER nonroot:nonroot
WORKDIR /home/nonroot

# --- Rust toolchain from internal rust mirror + cargo tools from internal crates mirror ---
ENV RUSTC_VERSION=1.88.0
ENV RUSTUP_HOME=/home/nonroot/.rustup
ENV PATH=/home/nonroot/.cargo/bin:${PATH}
ENV RUSTUP_UPDATE_ROOT=http://rust.inhuawei.com/rustup-static/rustup
ENV RUSTUP_DIST_SERVER=http://rust.inhuawei.com/rustup-static

ARG CARGO_AUDITABLE_VERSION=0.7.0
ARG CARGO_CHEF_VERSION=0.1.71

# Configure cargo to use the internal crates.io mirror, then install toolchain + the two
# cargo tools the storage build uses (cargo-auditable, cargo-chef). The other cargo-install
# crates (hakari/deny/hack/nextest/diesel_cli) are CI-only and stripped.
RUN curl -sSfO http://rust.inhuawei.com/rustup-static/rustup-init.sh && \
    chmod +x rustup-init.sh && \
    ./rustup-init.sh -y --default-toolchain ${RUSTC_VERSION} && \
    rm rustup-init.sh && \
    . "$HOME/.cargo/env" && \
    mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml && \
    rustup component add llvm-tools rustfmt clippy && \
    cargo install cargo-auditable --locked --version "${CARGO_AUDITABLE_VERSION}" && \
    cargo install cargo-chef --locked --version "${CARGO_CHEF_VERSION}" && \
    # If system lld is unavailable (HCE has no lld package), create ld.lld symlink
    # from rust-lld (bundled in llvm-tools). storage RUSTFLAGS use -fuse-ld=lld,
    # which makes clang look for ld.lld in PATH.
    command -v ld.lld >/dev/null 2>&1 || \
        ln -sf "$(find "$RUSTUP_HOME" -name rust-lld | head -1)" \
        /home/nonroot/.cargo/bin/ld.lld && \
    rm -rf /home/nonroot/.cargo/registry /home/nonroot/.cargo/git

# Sanity: show what we got
RUN whoami && \
    cargo --version --verbose && \
    rustc --version --verbose && \
    clang --version && \
    ld.lld --version && \
    protoc --version && \
    ls /usr/local/icu/lib/libicuuc.a
