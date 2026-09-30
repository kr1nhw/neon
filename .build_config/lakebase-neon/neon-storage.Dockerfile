### Creates a storage Docker image with postgres, pageserver, safekeeper and proxy binaries.
### The image itself is mainly used as a container for the binaries and for starting e2e tests with custom parameters.
### By default, the binaries inside the image have some mock parameters and can start, but are not intended to be used
### inside this image in the real deployments.
ARG REPOSITORY=ghcr.io/neondatabase
ARG IMAGE=build-tools
ARG TAG=pinned
ARG DEBIAN_VERSION=bookworm
ARG DEBIAN_FLAVOR=${DEBIAN_VERSION}-slim
# build-tools image tag (was hardcoded 1.0.1.20260819155750 in 3 stages). build.sh
# passes BUILD_TOOLS_TAG; default keeps the previously-pinned tag.
ARG BUILD_TOOLS_TAG=1.0.1.20260819155750
# Multi-arch: HCE base images are tagged hce_x86_64 / hce_aarch64. build.sh passes
# HCE_ARCH (x86_64|aarch64) + HCE_IMAGE_TAG for the final runtime stage.
ARG HCE_ARCH=x86_64
ARG HCE_IMAGE_TAG=2.0.2607.1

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
FROM registry-cbu.huawei.com/lakebase/neondatabase/build-tools:${BUILD_TOOLS_TAG} AS pg-build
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
    && make -j $(nproc) -s postgres

# 2. Prepare cargo-chef recipe
FROM registry-cbu.huawei.com/lakebase/neondatabase/build-tools:${BUILD_TOOLS_TAG} AS plan
WORKDIR /home/nonroot

COPY --chown=nonroot . .

RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml

# Offline neon git deps: the 4 github forks (rust-postgres, azure-sdk-for-rust,
# tokio-epoll-uring, framed-websockets) are pre-cloned into 3rd/git-deps/ on a
# connected box. Redirect their git URLs to local file:// paths so cargo never
# hits github. crates.io deps still flow through the internal crates mirror
# configured in the build-tools base image.
COPY --chown=nonroot /code /opt/neon-git-deps/
RUN git config --global url."file:///opt/neon-git-deps/rust-postgres".insteadOf "https://github.com/neondatabase/rust-postgres.git" && \
    git config --global url."file:///opt/neon-git-deps/azure-sdk-for-rust".insteadOf "https://github.com/neondatabase/azure-sdk-for-rust.git" && \
    git config --global url."file:///opt/neon-git-deps/tokio-epoll-uring".insteadOf "https://github.com/neondatabase/tokio-epoll-uring.git" && \
    git config --global url."file:///opt/neon-git-deps/framed-websockets".insteadOf "https://github.com/neondatabase/framed-websockets"
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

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
FROM registry-cbu.huawei.com/lakebase/neondatabase/build-tools:${BUILD_TOOLS_TAG} AS build
WORKDIR /home/nonroot
ARG GIT_VERSION=local
ARG BUILD_TAG
ARG ADDITIONAL_RUSTFLAGS=""
ARG IO_ALIGNMENT=512
ENV CARGO_FEATURES="default"

RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml

# Offline neon git deps (same redirect as the plan stage). crates.io deps come
# from the internal crates mirror baked into the build-tools base image, so no
# cargo vendor / CARGO_NET_OFFLINE here -- only the 4 github forks are local.
COPY --chown=nonroot /code /opt/neon-git-deps/
RUN git config --global url."file:///opt/neon-git-deps/rust-postgres".insteadOf "https://github.com/neondatabase/rust-postgres.git" && \
    git config --global url."file:///opt/neon-git-deps/azure-sdk-for-rust".insteadOf "https://github.com/neondatabase/azure-sdk-for-rust.git" && \
    git config --global url."file:///opt/neon-git-deps/tokio-epoll-uring".insteadOf "https://github.com/neondatabase/tokio-epoll-uring.git" && \
    git config --global url."file:///opt/neon-git-deps/framed-websockets".insteadOf "https://github.com/neondatabase/framed-websockets"
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

# 3. Build cargo dependencies. Note that this step doesn't depend on anything else than
# `recipe.json`, so the layer can be reused as long as none of the dependencies change.
COPY --from=plan     /home/nonroot/recipe.json                              recipe.json
RUN --mount=type=cache,target=/home/nonroot/.cargo/registry,mode=0777 \
    --mount=type=cache,target=/home/nonroot/.cargo/git,mode=0777 \
    --mount=type=cache,target=/home/nonroot/target,mode=0777 \
    RUSTFLAGS="-Clinker=clang -Clink-arg=-fuse-ld=lld -Clink-arg=-Wl,--no-rosegment -Cforce-frame-pointers=yes ${ADDITIONAL_RUSTFLAGS}" cargo chef cook --release --recipe-path recipe.json

# Perform the main build. We reuse the Postgres build artifacts from the intermediate 'pg-build'
# layer, and the cargo dependencies built in the previous step.
COPY --chown=nonroot --from=pg-build /home/nonroot/pg_install/ pg_install
COPY --chown=nonroot . .
COPY --chown=nonroot --from=plan     /home/nonroot/proxy/Cargo.toml         proxy/Cargo.toml
COPY --chown=nonroot --from=plan     /home/nonroot/Cargo.lock               Cargo.lock

RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml


RUN --mount=type=cache,target=/home/nonroot/.cargo/registry,mode=0777 \
    --mount=type=cache,target=/home/nonroot/.cargo/git,mode=0777 \
    --mount=type=cache,target=/home/nonroot/target,mode=0777 \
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
    && make -j $(nproc) -s neon-pg-ext

# Assemble the final image
# Base image: HCE 2.0 (registry-cbu.huawei.com/hce_docker/hce_${HCE_ARCH}:${HCE_IMAGE_TAG}),
# replacing the externally-imported debian:bookworm-slim (non-compliant), the
# same base used by compute-node.Dockerfile. registry-cbu/hce_docker is pullable
# by the build daemon, so no re-tag/push is needed. HCE is RPM-based: COPY an
# internal HCE yum repo (.build_config/lakebase-neon/hce.repo), install runtime
# libs with yum, then drop the repo. Package names follow the *-devel convention.
# HCE_ARCH (x86_64|aarch64) selects the matching arch image.
FROM registry-cbu.huawei.com/hce_docker/hce_${HCE_ARCH}:${HCE_IMAGE_TAG}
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

# --- runtime log persistence (日志落盘) ---
# neon services log to stdout/stderr; the entrypoint tees them to a rotating log
# file under /data/logs (on the /data volume), keeping `docker logs` working.
# Override at runtime: LOG_DIR / LOG_FILE / SERVICE_NAME / LOG_MAX_BYTES / LOG_KEEP.
COPY .build_config/lakebase-neon/neon-entrypoint.sh /usr/local/bin/neon-entrypoint.sh
RUN chmod 0755 /usr/local/bin/neon-entrypoint.sh && \
    mkdir -p /data/logs && \
    chown -R neon:neon /data/logs

VOLUME ["/data"]
USER neon
EXPOSE 6400
EXPOSE 9898

# ENTRYPOINT wraps the original CMD (pageserver args) to persist logs to disk.
# CMD stays the pageserver invocation; override args to run other services
# (e.g. `safekeeper -D /data/.neon`, proxy, storage_broker) — same log file.
ENTRYPOINT ["/usr/local/bin/neon-entrypoint.sh"]
CMD ["/usr/local/bin/pageserver", "-D", "/data/.neon"]
