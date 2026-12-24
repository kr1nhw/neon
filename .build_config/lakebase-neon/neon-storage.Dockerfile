### Creates a storage Docker image with postgres, pageserver, safekeeper and proxy binaries.
### The image itself is mainly used as a container for the binaries and for starting e2e tests with custom parameters.
### By default, the binaries inside the image have some mock parameters and can start, but are not intended to be used
### inside this image in the real deployments.
ARG REPOSITORY=ghcr.io/neondatabase
ARG IMAGE=build-tools
ARG TAG=pinned
ARG DEBIAN_VERSION=bookworm
ARG DEBIAN_FLAVOR=${DEBIAN_VERSION}-slim
# build-tools image tag. build.sh passes BUILD_TOOLS_TAG (arch-specific default
# if not explicitly set); this ARG default is a fallback for manual builds only.
ARG BUILD_TOOLS_TAG=1.0.0.SNAPSHOT.20261012170938.x86_64
# BUILD_TOOLS_IMAGE: full image ref for the build-tools base (3 stages use it).
# build.sh retags the pre-pulled image to a local name to avoid BuildKit x509.
ARG BUILD_TOOLS_IMAGE=registry-cbu.huawei.com/lakebase/neondatabase/build-tools:${BUILD_TOOLS_TAG}
# Multi-arch: HCE_BASE_IMAGE is the full image ref (arch-specific), passed by
# build.sh for the final runtime stage.
ARG HCE_BASE_IMAGE=registry-cbu.huawei.com/hce_docker/hce_x86_64:2.0.2607.1

# Internal apt mirror for the runtime stage (same mirror the build-tools base
# image uses). The final stage is a fresh debian slim with no public-internet
# access, so point apt at the internal mirror instead of deb.debian.org.

# Here are the INDEX DIGESTS for the images we use.
# You can get them following next steps for now:
# 1. Get an authentication token from DockerHub:
#    TOKEN=$(curl -s "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/debian:pull" | jq -r .token)
# 2. Using that token, query index for the given tag:
#    curl -s -H "Authorization: Bearer $TOKEN" \
#       -H "Accept: application/vnd.docker.distribution.manifest.list.v2+json" \
#       "https://registry.hub.docker.com/v2/library/debian/manifests/bullseye-slim" \
#       -I | grep -i docker-content-digest
# 3. As a next step, TODO(fedordikarev): create script and schedule workflow to run these checks
#    and updates on regular bases and in automated way.
ARG BOOKWORM_SLIM_SHA=sha256:40b107342c492725bc7aacbe93a49945445191ae364184a6d24fedb28172f6f7
ARG BULLSEYE_SLIM_SHA=sha256:e831d9a884d63734fe3dd9c491ed9a5a3d4c6a6d32c5b14f2067357c49b0b7e1

# Here we use ${var/search/replace} syntax, to check
# if base image is one of the images, we pin image index for.
# If var will match one the known images, we will replace it with the known sha.
# If no match, than value will be unaffected, and will process with no-pinned image.
ARG BASE_IMAGE_SHA=debian:${DEBIAN_FLAVOR}
# Naive way:
#
# 1. COPY . .
# 1. make neon-pg-ext
# 2. cargo build <storage binaries>
#
# But to enable docker to cache intermediate layers, we perform a few preparatory steps:
#
# - Build all postgres versions, depending on just the contents of vendor/
# - Use cargo chef to build all rust dependencies

# 1. Build all postgres versions
FROM ${BUILD_TOOLS_IMAGE} AS pg-build
ARG BUILD_JOBS=8
ARG CARGO_JOBS=4
ENV BUILD_JOBS=${BUILD_JOBS:-8}
ENV CARGO_BUILD_JOBS=${CARGO_JOBS:-4}
WORKDIR /home/nonroot

COPY --chown=nonroot vendor/postgres-v14 vendor/postgres-v14
COPY --chown=nonroot vendor/postgres-v15 vendor/postgres-v15
COPY --chown=nonroot vendor/postgres-v16 vendor/postgres-v16
COPY --chown=nonroot vendor/postgres-v17 vendor/postgres-v17
COPY --chown=nonroot Makefile Makefile
COPY --chown=nonroot postgres.mk postgres.mk
COPY --chown=nonroot scripts/ninstall.sh scripts/ninstall.sh

ENV BUILD_TYPE=release
RUN set -e \
    && make -j ${BUILD_JOBS} -s postgres

# Build pgvector into the v17 install, so the pageserver's run_initdb can
# `CREATE EXTENSION vector` in template1. New databases inherit it, and the
# jobserver can then skip enableDefaultExtensions. `code/pgvector` is checked
# out by the build pipeline (same as compute-node.Dockerfile).
COPY --chown=nonroot compute/patches/pgvector.patch /tmp/pgvector.patch
COPY --chown=nonroot code/pgvector /tmp/pgvector-src
RUN set -e \
    && cd /tmp/pgvector-src \
    && patch -p1 < /tmp/pgvector.patch \
    && make -j ${BUILD_JOBS} OPTFLAGS="" PG_CONFIG=/home/nonroot/pg_install/v17/bin/pg_config \
    && make install PG_CONFIG=/home/nonroot/pg_install/v17/bin/pg_config \
    && echo 'trusted = true' >> /home/nonroot/pg_install/v17/share/postgresql/extension/vector.control

# 2. Prepare cargo-chef recipe
FROM ${BUILD_TOOLS_IMAGE} AS plan
WORKDIR /home/nonroot

COPY --chown=nonroot . .

RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml

# Offline neon git deps: the 4 github forks (rust-postgres, azure-sdk-for-rust,
# tokio-epoll-uring, framed-websockets) are pre-cloned into 3rd/git-deps/ on a
# connected box. Redirect their git URLs to local file:// paths so cargo never
# hits github. crates.io deps still flow through the internal crates mirror
# configured in the build-tools base image.
# NOTE: `rust-postgres` stays on the approved fork branch `neon`, but its GaussDB
# sha256 authentication patch is applied with `patch` to a local copy in
# `.deps/rust-postgres` and wired into the manifest at build time (see
# third_party/rust-postgres-gaussdb/README.md), so that copy must exist before
# `cargo chef prepare`.
COPY --chown=nonroot /code /opt/neon-git-deps/
RUN git config --global url."file:///opt/neon-git-deps/rust-postgres".insteadOf "https://codehub-g.huawei.com/opensourcecenter/neondatabase/rust-postgres.git" && \
    git config --global url."file:///opt/neon-git-deps/azure-sdk-for-rust".insteadOf "https://codehub-g.huawei.com/opensourcecenter/neondatabase/azure-sdk-for-rust.git" && \
    git config --global url."file:///opt/neon-git-deps/tokio-epoll-uring".insteadOf "https://codehub-g.huawei.com/opensourcecenter/neondatabase/tokio-epoll-uring.git" && \
    git config --global url."file:///opt/neon-git-deps/framed-websockets".insteadOf "https://codehub-g.huawei.com/opensourcecenter/neondatabase/framed-websockets.git"
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

# Materialize the patched rust-postgres sources and wire them into the manifest. The
# committed Cargo.toml stays resolvable without `.deps` (lint and CodeCheck run on a clean
# checkout), so the build appends the path overrides itself. The layer is cached until the
# patch, the pinned base commit or this Dockerfile changes.
RUN mkdir -p .deps && rm -rf .deps/rust-postgres \
    && cp -R /opt/neon-git-deps/rust-postgres .deps/rust-postgres \
    && patch -p1 -d .deps/rust-postgres < third_party/rust-postgres-gaussdb/0001-gaussdb-sha256-auth.patch \
    && cat third_party/rust-postgres-gaussdb/Cargo.patch.toml >> Cargo.toml \
    && sed -i '/^\[patch.crates-io\]$/,/^\[/ s|^tokio-postgres = { git = [^}]*}$|tokio-postgres = { path = ".deps/rust-postgres/tokio-postgres" }|' Cargo.toml

#RUN --mount=type=secret,uid=1000,id=SUBZERO_ACCESS_TOKEN \
#    set -e \
#    && if [ -s /run/secrets/SUBZERO_ACCESS_TOKEN ]; then \
#        export CARGO_NET_GIT_FETCH_WITH_CLI=true && \
#        git config --global url."https://$(cat /run/secrets/SUBZERO_ACCESS_TOKEN)@github.com/neondatabase/subzero".insteadOf "https://github.com/neondatabase/subzero" && \
#        cargo add -p proxy subzero-core --git https://github.com/neondatabase/subzero --rev 396264617e78e8be428682f87469bb25429af88a; \
#    fi \
#    && cargo chef prepare --recipe-path recipe.json
RUN cargo chef prepare --recipe-path recipe.json

# Main build image
FROM ${BUILD_TOOLS_IMAGE} AS build
WORKDIR /home/nonroot
ARG GIT_VERSION=local
ARG BUILD_TAG
ARG ADDITIONAL_RUSTFLAGS=""
ARG IO_ALIGNMENT=512
ARG BUILD_JOBS=8
ARG CARGO_JOBS=4
ENV CARGO_FEATURES="default"
ENV CARGO_BUILD_JOBS=${CARGO_JOBS:-4}

RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml

# Offline neon git deps (same redirect as the plan stage). crates.io deps come
# from the internal crates mirror baked into the build-tools base image, so no
# cargo vendor / CARGO_NET_OFFLINE here -- only the 4 github forks are local.
# (rust-postgres keeps the approved branch; its GaussDB patch is applied with
# `patch` below, same as the plan stage.)
COPY --chown=nonroot /code /opt/neon-git-deps/
RUN git config --global url."file:///opt/neon-git-deps/rust-postgres".insteadOf "https://codehub-g.huawei.com/opensourcecenter/neondatabase/rust-postgres.git" && \
    git config --global url."file:///opt/neon-git-deps/azure-sdk-for-rust".insteadOf "https://codehub-g.huawei.com/opensourcecenter/neondatabase/azure-sdk-for-rust.git" && \
    git config --global url."file:///opt/neon-git-deps/tokio-epoll-uring".insteadOf "https://codehub-g.huawei.com/opensourcecenter/neondatabase/tokio-epoll-uring.git" && \
    git config --global url."file:///opt/neon-git-deps/framed-websockets".insteadOf "https://codehub-g.huawei.com/opensourcecenter/neondatabase/framed-websockets.git"
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

# `cargo chef cook` resolves the workspace, and the GaussDB patch is wired in through
# `[patch]` path entries that this stage adds to the manifest, so the patched tree has to
# exist before it runs -- and the sources only arrive with `COPY . .` further down. Copy
# just the patch here (a few tens of KiB, so the layer stays cached independently of the
# source tree) and apply it.
COPY --chown=nonroot third_party/rust-postgres-gaussdb/ third_party/rust-postgres-gaussdb/
RUN mkdir -p .deps && rm -rf .deps/rust-postgres \
    && cp -R /opt/neon-git-deps/rust-postgres .deps/rust-postgres \
    && patch -p1 -d .deps/rust-postgres < third_party/rust-postgres-gaussdb/0001-gaussdb-sha256-auth.patch \
    && cat third_party/rust-postgres-gaussdb/Cargo.patch.toml >> Cargo.toml \
    && sed -i '/^\[patch.crates-io\]$/,/^\[/ s|^tokio-postgres = { git = [^}]*}$|tokio-postgres = { path = ".deps/rust-postgres/tokio-postgres" }|' Cargo.toml

# 3. Build cargo dependencies. Note that this step only needs `recipe.json`, the offline
# git deps and the patched tree staged above -- not the rest of the source tree, so the
# layer can be reused as long as none of the dependencies change.
COPY --from=plan     /home/nonroot/recipe.json                              recipe.json
RUN \
    RUSTFLAGS="-Clinker=clang -Clink-arg=-fuse-ld=lld -Clink-arg=-Wl,--no-rosegment -Cforce-frame-pointers=yes ${ADDITIONAL_RUSTFLAGS}" cargo chef cook --release --recipe-path recipe.json

# Perform the main build. We reuse the Postgres build artifacts from the intermediate 'pg-build'
# layer, and the cargo dependencies built in the previous step.
COPY --chown=nonroot --from=pg-build /home/nonroot/pg_install/ pg_install
COPY --chown=nonroot . .
COPY --chown=nonroot --from=plan     /home/nonroot/proxy/Cargo.toml         proxy/Cargo.toml
COPY --chown=nonroot --from=plan     /home/nonroot/Cargo.lock               Cargo.lock

RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml


# `cargo chef cook` replaces the sources of local packages with dummies (that is how it
# caches dependency builds), and the patched path dependencies are local packages too.
# Drop that tree and materialize the real one again from the offline mirror. `COPY . .`
# above restored the committed Cargo.toml, so the path overrides are appended again.
RUN mkdir -p .deps && rm -rf .deps/rust-postgres \
    && cp -R /opt/neon-git-deps/rust-postgres .deps/rust-postgres \
    && patch -p1 -d .deps/rust-postgres < third_party/rust-postgres-gaussdb/0001-gaussdb-sha256-auth.patch \
    && cat third_party/rust-postgres-gaussdb/Cargo.patch.toml >> Cargo.toml \
    && sed -i '/^\[patch.crates-io\]$/,/^\[/ s|^tokio-postgres = { git = [^}]*}$|tokio-postgres = { path = ".deps/rust-postgres/tokio-postgres" }|' Cargo.toml

RUN \
    RUSTFLAGS="-Clinker=clang -Clink-arg=-fuse-ld=lld -Clink-arg=-Wl,--no-rosegment -Cforce-frame-pointers=yes ${ADDITIONAL_RUSTFLAGS}" cargo auditable build \
      --features $CARGO_FEATURES \
      --bin pg_sni_router  \
      --bin pageserver  \
      --bin pagectl  \
      --bin safekeeper  \
      --bin storage_broker  \
      --bin storage_controller  \
      --bin proxy  \
      --bin endpoint_storage \
      --bin neon_local \
      --bin storage_scrubber \
      --release \
    && make -j ${BUILD_JOBS} -s neon-pg-ext

# Assemble the final image
# Base image: HCE 2.0 (HCE_BASE_IMAGE, arch-specific full ref passed by build.sh),
# replacing the externally-imported debian:bookworm-slim (non-compliant), the
# same base used by compute-node.Dockerfile. registry-cbu is pullable
# by the build daemon, so no re-tag/push is needed. HCE is RPM-based: COPY an
# internal HCE yum repo (.build_config/lakebase-neon/hce.repo), install runtime
# libs with yum, then drop the repo. Package names follow the *-devel convention.
FROM ${HCE_BASE_IMAGE}
ARG DEBIAN_VERSION
WORKDIR /data

# Pre-fetched awscli installer (was a curl to awscli.amazonaws.com). Pick the
# matching arch zip on a connected box and place at 3rd/awscliv2.zip.
COPY 3rd/awscli-exe-linux-x86_64.zip .
COPY 3rd/awscli-exe-linux-aarch64.zip .

# Internal HCE yum repo (see .build_config/lakebase-neon/hce.repo; docker
# build context is repo root, see build.sh: `docker build ... .`).
COPY .build_config/lakebase-neon/hce.repo /etc/yum.repos.d/hce.repo

RUN set -e \
    && yum makecache \
    && yum install -y \
        readline-devel \
        libseccomp-devel \
        ca-certificates \
        openssl \
        unzip \
        curl \
    && ARCH=$(uname -m) \
    && if [ "$ARCH" = "x86_64" ]; then \
        mv awscli-exe-linux-x86_64.zip awscliv2.zip; \
    elif [ "$ARCH" = "aarch64" ]; then \
        mv awscli-exe-linux-aarch64.zip awscliv2.zip; \
    else \
        echo "Unsupported architecture: $ARCH" && exit 1; \
    fi \
    && unzip awscliv2.zip \
    && ./aws/install \
    && rm -rf awscli awscliv2.zip \
    && yum clean all \
    && rm -f /etc/yum.repos.d/hce.repo \
    && rm -rf /var/cache/yum /tmp/* /var/tmp/* \
    && useradd -d /data neon \
    && chown -R neon:neon /data

COPY --from=build --chown=neon:neon /home/nonroot/target/release/pg_sni_router       /usr/local/bin
COPY --from=build --chown=neon:neon /home/nonroot/target/release/pageserver          /usr/local/bin
COPY --from=build --chown=neon:neon /home/nonroot/target/release/pagectl             /usr/local/bin
COPY --from=build --chown=neon:neon /home/nonroot/target/release/safekeeper          /usr/local/bin
COPY --from=build --chown=neon:neon /home/nonroot/target/release/storage_broker      /usr/local/bin
COPY --from=build --chown=neon:neon /home/nonroot/target/release/storage_controller  /usr/local/bin
COPY --from=build --chown=neon:neon /home/nonroot/target/release/proxy               /usr/local/bin
COPY --from=build --chown=neon:neon /home/nonroot/target/release/endpoint_storage    /usr/local/bin
COPY --from=build --chown=neon:neon /home/nonroot/target/release/neon_local          /usr/local/bin
COPY --from=build --chown=neon:neon /home/nonroot/target/release/storage_scrubber    /usr/local/bin
COPY --from=build /home/nonroot/pg_install/v14 /usr/local/v14/
COPY --from=build /home/nonroot/pg_install/v15 /usr/local/v15/
COPY --from=build /home/nonroot/pg_install/v16 /usr/local/v16/
COPY --from=build /home/nonroot/pg_install/v17 /usr/local/v17/

# Deprecated: Old deployment scripts use this tarball which contains all the Postgres binaries.
# That's obsolete, since all the same files are also present under /usr/local/v*. But to keep the
# old scripts working for now, create the tarball.
RUN tar -C /usr/local -cvzf /data/postgres_install.tar.gz v14 v15 v16 v17

# By default, pageserver uses `.neon/` working directory in WORKDIR, so create one and fill it with the dummy config.
# Now, when `docker run ... pageserver` is run, it can start without errors, yet will have some default dummy values.
RUN mkdir -p /data/.neon/ && \
  echo "id=1234" > "/data/.neon/identity.toml" && \
  echo "broker_endpoint='http://storage_broker:50051'\n" \
       "pg_distrib_dir='/usr/local/'\n" \
       "listen_pg_addr='0.0.0.0:6400'\n" \
       "listen_http_addr='0.0.0.0:9898'\n" \
       "availability_zone='local'\n" \
  > /data/.neon/pageserver.toml && \
  chown -R neon:neon /data/.neon

# --- runtime log persistence ---
# All neon storage services (pageserver, safekeeper, storage_broker,
# storage_controller, proxy, endpoint_storage, neon_local, storage_scrubber)
# check the NEON_LOG_DIRECTORY env var at startup via libs/utils/src/logging.rs
# and proxy/src/logging.rs. If set, a daily rotating file appender writes logs
# to $NEON_LOG_DIRECTORY/<service_name>.yyyy-MM-dd (7-day retention).
# If unset or the directory is inaccessible, services fall back to stderr only.
#
# NEON_LOG_SERVICE_NAME should be set per-container to distinguish services
# (e.g. "pageserver", "safekeeper", "proxy"). Default is "neon".
ENV NEON_LOG_DIRECTORY=/logs
RUN mkdir -p /logs && chown -R neon:neon /logs

VOLUME ["/data", "/logs"]
USER neon
EXPOSE 6400
EXPOSE 9898

CMD ["/usr/local/bin/pageserver", "-D", "/data/.neon"]
