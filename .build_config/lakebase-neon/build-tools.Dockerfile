### Stripped offline build-tools image.
###
### Only what's needed to BUILD the neon storage image (./Dockerfile):
###   - system libs + clang/llvm/lld (apt, internal mirror)
###   - rust toolchain + cargo-auditable + cargo-chef (internal rust mirror)
###   - protoc 25.1 (GitHub -> pre-fetched into 3rd/, COPY'd in)
###   - static ICU 67.1 (GitHub -> pre-fetched into 3rd/, COPY'd in, built; PG is built --with-icu)
###
### Stripped (CI/test/deploy only, not needed to build storage):
###   pgcopydb + pgdg apt repo, sql_exporter, s5cmd, node, docker-cli, awscli,
###   lcov + CPAN, pyenv + python + pip, mold (-> lld), cargo hakari/deny/hack/nextest/diesel_cli.
###
### All network goes through INTERNAL mirrors; the only GitHub artifacts (icu, protoc)
### are pre-fetched on a connected box into 3rd/build-tools/ and COPY'd in, so the
### docker build itself needs no GitHub access.
###
### Build (context = repo root):
###   docker build -f build-tools/Dockerfile.offline \
###     --build-arg APT_BASE_URL=http://internal-apt/debian \
###     --build-arg APT_LLVM_URL=http://internal-apt/llvm \
###     --build-arg RUSTUP_DIST_SERVER=https://internal-rust \
###     --build-arg RUSTUP_UPDATE_ROOT=https://internal-rust/rustup \
###     --build-arg CARGO_REGISTRY_URL=sparse+https://internal-rust/crates/ \
###     -t build-tools:offline .
### Then build storage with: --build-arg REPOSITORY=<your-registry> --build-arg IMAGE=build-tools --build-arg TAG=offline
### and remember to change ./Dockerfile RUSTFLAGS from -fuse-ld=mold to -fuse-ld=lld (mold is gone).

ARG DEBIAN_VERSION=bookworm
ARG DEBIAN_FLAVOR=${DEBIAN_VERSION}-slim

# Pinned Debian index digests (same as upstream; keep so the base image is reproducible).
ARG BOOKWORM_SLIM_SHA=sha256:40b107342c492725bc7aacbe93a49945445191ae364184a6d24fedb28172f6f7
ARG BULLSEYE_SLIM_SHA=sha256:e831d9a884d63734fe3dd9c491ed9a5a3d4c6a6d32c5b14f2067357c49b0b7e1

# --- Internal mirror URLs (override with --build-arg) ---
ARG APT_BASE_URL=http://internal-apt/debian
ARG APT_LLVM_URL=http://internal-apt/llvm
ARG RUSTUP_DIST_SERVER=https://internal-rust
ARG RUSTUP_UPDATE_ROOT=https://internal-rust/rustup
ARG CARGO_REGISTRY_URL=sparse+https://internal-rust/crates/

FROM registry-cbu.huawei.com/test_0714/neondatabase/debian:bookworm-slim AS build_tools

ARG DEBIAN_VERSION
ARG APT_BASE_URL
ARG APT_LLVM_URL
ARG RUSTUP_DIST_SERVER
ARG RUSTUP_UPDATE_ROOT
ARG CARGO_REGISTRY_URL

RUN find /etc/apt -name '*.sources' -o -name '*.list' | xargs -r sed -i 's|deb.debian.org|mirrors.tools.huawei.com|g'

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# nonroot user (storage build runs as nonroot)
RUN useradd -ms /bin/bash nonroot -b /home

# --- apt: point everything at the internal mirror, install system + clang/llvm/lld ---
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        autoconf \
        automake \
        bison \
        build-essential \
        ca-certificates \
        cmake \
        curl \
        flex \
        gdb \
        git \
        gnupg \
        gzip \
        jq \
        libbz2-dev \
        libcurl4-openssl-dev \
        libffi-dev \
        liblzma-dev \
        libncurses5-dev \
        libncursesw5-dev \
        libpq-dev \
        libpq5 \
        libreadline-dev \
        libseccomp-dev \
        libsqlite3-dev \
        libssl-dev \
        $([[ "${DEBIAN_VERSION}" = "bullseye" ]] && echo libstdc++-10-dev || echo libstdc++-11-dev) \
        libtool \
        libxml2-dev \
        libxmlsec1-dev \
        libxxhash-dev \
        lsof \
        make \
        netcat-openbsd \
        net-tools \
        openssh-client \
        parallel \
        pkg-config \
        unzip \
        wget \
        xz-utils \
        zlib1g-dev \
        zstd \
        clang \
        llvm \
        lld \
    && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && \
    for f in /usr/bin/clang* /usr/bin/llvm* /usr/bin/lld /usr/bin/ld.lld; do \
        [ -e "$f" ] && case "$f" in *-[0-9]*) ln -sf "$f" "${f%-*}" ;; esac; \
    done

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

# sudo (some make steps may use it; docker group dropped since docker-cli is stripped)
RUN usermod -aG sudo nonroot && \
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
    rm -rf /home/nonroot/.cargo/registry /home/nonroot/.cargo/git

# Sanity: show what we got
RUN whoami && \
    cargo --version --verbose && \
    rustc --version --verbose && \
    clang --version && \
    ld.lld --version && \
    protoc --version && \
    ls /usr/local/icu/lib/libicuuc.a
