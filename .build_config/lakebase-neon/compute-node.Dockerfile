#
# This Dockerfile builds the compute image. It is built multiple times to produce
# different images for each PostgreSQL major version.
#
# Base image: HCE 2.0 (registry-cbu.huawei.com/hce_docker/hce_x86_64:2.0.2607.1),
# replacing the externally-imported debian:bookworm-slim (non-compliant). yum is used
# instead of apt; package names follow *-devel convention. HCE ships its own internal
# yum repo, so no external repo COPY is needed (the HCE repo config is reused across
# all build stages; build-deps is the base for ~30 inheriting layers).
#
# ## Intermediary layers
#
# build-tools:   This contains Rust compiler toolchain and other tools needed at compile
#                time. This is also used for the storage builds. This image is defined in
#                build-tools/Dockerfile.
#
# build-deps:    Contains C compiler, other build tools, and compile-time dependencies
#                needed to compile PostgreSQL and most extensions. (Some extensions need
#                extra tools and libraries that are not included in this image. They are
#                installed in the extension-specific build stages.)
#
# pg-build:      Result of compiling PostgreSQL. The PostgreSQL binaries are copied from
#                this to the final image. This is also used as the base for compiling all
#                the extensions.
#
# compute-tools: This contains compute_ctl, the launcher program that starts Postgres
#                in Neon. It also contains a few other tools that are built from the
#                sources from this repository and used in compute VMs: 'fast_import' and
#                'local_proxy'
#
# ## Extensions
#
# By convention, the build of each extension consists of two layers:
#
# {extension}-src:   Contains the source tarball, possible neon-specific patches, and
#                    the extracted tarball with the patches applied. All of these are
#                    under the /ext-src/ directory.
#
# {extension}-build: Contains the installed extension files, under /usr/local/pgsql
#                    (in addition to the PostgreSQL binaries inherited from the pg-build
#                    image). A few extensions need extra libraries or other files
#                    installed elsewhere in the filesystem. They are installed by ONBUILD
#                    directives.
#
# These are merged together into two layers:
#
# all-extensions:    All the extension -build layers merged together
#
# extension-tests:   All the extension -src layers merged together. This is used by the
#                    extension tests. The tests are executed against the compiled image,
#                    but the tests need test scripts, expected result files etc. from the
#                    original sources, which are not included in the binary image.
#
# ## Extra components
#
# These are extra included in the compute image, but are not directly used by PostgreSQL
# itself.
#
# pgbouncer:         pgbouncer and its configuration
#
# sql_exporter:      Metrics exporter daemon.
#
# postgres_exporter: Another metrics exporter daemon, for different sets of metrics.
#
# The configuration files for the metrics exporters are under etc/ directory. We use
# a templating system to handle variations between different PostgreSQL versions,
# building slightly different config files for each PostgreSQL version.
#
#
# ## Final image
#
# The final image puts together the PostgreSQL binaries (pg-build), the compute tools
# (compute-tools), all the extensions (all-extensions) and the extra components into
# one image.
#
# VM image: The final image built by this dockerfile isn't actually the final image that
# we use in computes VMs. There's an extra step that adds some files and makes other
# small adjustments, and builds the QCOV2 filesystem image suitable for using in a VM.
# That step is done by the 'vm-builder' tool. See the vm-compute-node-image job in the
# build_and_test.yml github workflow for how that's done.

ARG PG_VERSION
ARG BUILD_TAG
ARG DEBIAN_VERSION=bookworm
ARG DEBIAN_FLAVOR=${DEBIAN_VERSION}-slim
# Multi-arch: HCE_BASE_IMAGE is the full image ref (arch-specific), passed by
# build.sh; TARGETARCH (amd64|arm64) drives the exporters stage's per-arch
# sha256 selection. Default keeps the previous x86 build.
ARG HCE_BASE_IMAGE=registry-cbu.huawei.com/hce_docker/hce_x86_64:2.0.2607.1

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

# BASE_IMAGE_SHA is now passed directly from the build script with the pinned digest.
# The substitution syntax (${var/pattern/replacement}) is not consistently supported
# across Docker/BuildKit versions, so we compute the final value externally.
ARG BASE_IMAGE_SHA=debian:${DEBIAN_FLAVOR}

# By default, build all PostgreSQL extensions. For quick local testing when you don't
# care about the extensions, pass EXTENSIONS=none or EXTENSIONS=minimal
ARG EXTENSIONS=all

#########################################################################################
#
# Layer "build-deps"
#
#########################################################################################
FROM ${HCE_BASE_IMAGE} AS build-deps
ARG DEBIAN_VERSION=bookworm

# Per-stage parallelism caps (differentiated C/C++ vs Rust).
# BuildKit runs 10+ stages in parallel. BUILD_JOBS=8 / CARGO_JOBS=4 pushes
# 16U32G to the limit (~36 GB theoretical peak, safe because not all stages
# peak simultaneously). If OOM, fall back to j6/j3 or upgrade class to 32U128G.
#   C/C++: BUILD_JOBS  → make -j, cmake --build -j
#   Rust:  CARGO_JOBS  → cargo uses CARGO_BUILD_JOBS env (no -j flag needed)
ARG BUILD_JOBS=8
ARG CARGO_JOBS=4
ENV BUILD_JOBS=${BUILD_JOBS:-8}
ENV CARGO_BUILD_JOBS=${CARGO_JOBS:-4}


# Internal HCE yum repo (see .build_config/lakebase-neon/hce.repo). sslverify=0
# skips the https cert check for repo.huaweicloud.com. KEPT here (not removed)
# because ~30 inheriting layers (FROM build-deps / FROM pg-build) reuse it for
# their own yum install; only the final shipped runtime stage removes it.
COPY .build_config/lakebase-neon/hce.repo /etc/yum.repos.d/hce.repo

# Keep in sync with build-tools/Dockerfile
ENV PROTOC_VERSION=25.1
# pgrx (Rust PG bindings) bindgen needs libclang.so; clang-devel provides it.
ENV LIBCLANG_PATH=/usr/lib64

# Use strict mode for bash to catch errors early
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# EulerOS 2.0SP9 base repo lacks ninja-build, clang-devel, jsonnet (verified on
# first build: "Unable to find a match: ninja-build clang-devel jsonnet").
# - ninja: install via pip (PyPI ninja wheel ships the binary, cross-distro),
#          using the internal pypi mirror (same one onnxruntime uses below).
#          pip-installed ninja is inherited by all ~30 build-deps child stages.
# - clang-devel: re-added for HCE (pgrx bindgen needs libclang.so); LIBCLANG_PATH set below.
# - jsonnet: dropped for now; re-add if a later extension compile reports it missing.
# pkgconfig verified present. libstdc++ headers come from gcc-c++ (no separate -dev).
RUN --mount=type=cache,target=/var/cache/yum \
    yum makecache && \
    yum install -y --allowerasing --nobest \
    cmake git autoconf automake libtool gcc gcc-c++ make bison flex readline-devel \
    zlib-devel libxml2-devel libcurl-devel libuuid-devel wget ca-certificates pkgconfig openssl-devel \
    libicu-devel libxslt-devel lz4-devel libzstd-devel zstd curl unzip python3-pip patch diffutils clang-devel \
    && true \
    # HCE ships pip 21.3.1 (new enough for PEP517/manylinux); no upgrade needed.
    # Upgrading the rpm-installed pip fails: "Cannot uninstall pip, RECORD file not found".
    && python3 -m pip install --index-url https://mirrors.tools.huawei.com/pypi/simple/ --trusted-host mirrors.tools.huawei.com ninja \
    && useradd -ms /bin/bash nonroot -b /home \
    # Install protoc from binary release, since the distro's version is too old. \
    && curl -fsSLk "https://cmc.cloudartifact.szv.dragon.tools.huawei.com/artifactory/opensource_general/protobuf/v${PROTOC_VERSION}/package/protoc-${PROTOC_VERSION}-linux-$(uname -m | sed 's/aarch64/aarch_64/g').zip" -o "protoc.zip" \
    && unzip -q protoc.zip -d protoc \
    && mv protoc/bin/protoc /usr/local/bin/protoc \
    && mv protoc/include/google /usr/local/include/google \
    && rm -rf protoc.zip protoc \
    # jsonnet + jsonnetfmt: HCE/openEuler lack the package; install the prebuilt
    # 0.20.0 binary from cmc.cloudartifact (compute/Makefile uses jsonnet with
    # importstr to generate neon_collector/sql_exporter yml files).
    && curl -fsSLk "https://cmc.cloudartifact.szv.dragon.tools.huawei.com/artifactory/opensource_general/jsonnet/0.20.0/package/jsonnet-0.20.0.tar.gz" -o /tmp/jsonnet.tar.gz \
    && mkdir -p /tmp/jsonnet-dir \
    && tar xzf /tmp/jsonnet.tar.gz -C /tmp/jsonnet-dir \
    # cmc jsonnet-0.20.0.tar.gz is the SOURCE tree (CMakeLists.txt + test_suite),
    # not a prebuilt binary; build jsonnet + jsonnetfmt with cmake/ninja.
    && cmake -S /tmp/jsonnet-dir/jsonnet-0.20.0 -B /tmp/jsonnet-build -DCMAKE_BUILD_TYPE=Release -GNinja -DBUILD_TESTS=OFF \
    && cmake --build /tmp/jsonnet-build -j ${BUILD_JOBS} --target jsonnet jsonnetfmt \
    && install -m 0755 /tmp/jsonnet-build/jsonnet /usr/local/bin/jsonnet \
    && install -m 0755 /tmp/jsonnet-build/jsonnetfmt /usr/local/bin/jsonnetfmt \
    && rm -rf /tmp/jsonnet.tar.gz /tmp/jsonnet-dir /tmp/jsonnet-build

#########################################################################################
#
# Layer "pg-build"
# Build Postgres from the neon postgres repository.
#
#########################################################################################
FROM build-deps AS pg-build
ARG PG_VERSION
ARG BUILD_JOBS=8
ARG CARGO_JOBS=4
ENV BUILD_JOBS=${BUILD_JOBS:-8}
ENV CARGO_BUILD_JOBS=${CARGO_JOBS:-4}
COPY vendor/postgres-${PG_VERSION:?} postgres
COPY compute/patches/postgres_fdw.patch .
COPY compute/patches/pg_stat_statements_pg14-16.patch .
COPY compute/patches/pg_stat_statements_pg17.patch .
RUN cd postgres && \
    # Apply patches to some contrib extensions
    # For example, we need to grant EXECUTE on pg_stat_statements_reset() to {privileged_role_name}.
    # In vanilla Postgres this function is limited to Postgres role superuser.
    # In Neon we have {privileged_role_name} role that is not a superuser but replaces superuser in some cases.
    # We could add the additional grant statements to the Postgres repository but it would be hard to maintain,
    # whenever we need to pick up a new Postgres version and we want to limit the changes in our Postgres fork,
    # so we do it here.
    case "${PG_VERSION}" in \
    "v14" | "v15" | "v16") \
    patch -p1 < /pg_stat_statements_pg14-16.patch; \
    ;; \
    "v17") \
    patch -p1 < /pg_stat_statements_pg17.patch; \
    ;; \
    *) \
    # To do not forget to migrate patches to the next major version
    echo "No contrib patches for this PostgreSQL version" && exit 1;; \
    esac && \
    patch -p1 < /postgres_fdw.patch && \
    export CONFIGURE_CMD="./configure CFLAGS='-O2 -g3 -fsigned-char' --enable-debug --with-openssl --with-uuid=e2fs \
    --with-icu --with-libxml --with-libxslt --with-lz4" && \
    if [ "${PG_VERSION:?}" != "v14" ]; then \
        # zstd is available only from PG15; HCE 2.0 ships zstd 1.5+ (>= 1.4.0)
        export CONFIGURE_CMD="${CONFIGURE_CMD} --with-zstd"; \
    fi && \
    eval $CONFIGURE_CMD && \
    make MAKELEVEL=0 -j ${BUILD_JOBS} -s install && \
    make MAKELEVEL=0 -j ${BUILD_JOBS} -s -C contrib/ install && \
    # Enable some of contrib extensions
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/autoinc.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/dblink.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/postgres_fdw.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/bloom.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/earthdistance.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/insert_username.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/intagg.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/moddatetime.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pg_stat_statements.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pgrowlocks.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pgstattuple.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/refint.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/xml2.control

# Set PATH for all the subsequent build steps
ENV PATH="/usr/local/pgsql/bin:$PATH"

#########################################################################################
#
# Layer "postgis-build"
# Build PostGIS from the upstream PostGIS mirror.
#
#########################################################################################
FROM build-deps AS postgis-src
ARG DEBIAN_VERSION=bookworm
ARG PG_VERSION

# Postgis 3.5.0 requires SFCGAL 1.4+
#
# It would be nice to update all versions together, but we must solve the SFCGAL dependency first.
# SFCGAL > 1.3 requires CGAL > 5.2, Bullseye's libcgal-dev is 5.2
# and also we must check backward compatibility with older versions of PostGIS.
#
# Use new version only for v17
WORKDIR /ext-src
COPY 3rd/SFCGAL-v1.4.1.tar.gz /ext-src
COPY 3rd/SFCGAL-v1.3.10.tar.gz /ext-src

RUN case "${DEBIAN_VERSION}" in \
    "bookworm") \
        export SFCGAL_VERSION=1.4.1 \
        export SFCGAL_CHECKSUM=1800c8a26241588f11cddcf433049e9b9aea902e923414d2ecef33a3295626c3 \
    ;; \
    "bullseye") \
        export SFCGAL_VERSION=1.3.10 \
        export SFCGAL_CHECKSUM=4e39b3b2adada6254a7bdba6d297bb28e1a9835a9f879b74f37e2dab70203232 \
    ;; \
    *) \
        echo "unexpected PostgreSQL version" && exit 1 \
    ;; \
    esac && \
    cp SFCGAL-v${SFCGAL_VERSION}.tar.gz SFCGAL.tar.gz && \
    echo "${SFCGAL_CHECKSUM} SFCGAL.tar.gz" | sha256sum --check && \
    mkdir sfcgal-src && cd sfcgal-src && tar xzf ../SFCGAL.tar.gz --strip-components=1 -C .

# Postgis 3.5.0 supports v17
WORKDIR /ext-src
COPY 3rd/postgis-3.5.0.tar.gz /ext-src
COPY 3rd/postgis-3.3.3.tar.gz /ext-src
RUN case "${PG_VERSION:?}" in \
    "v17") \
        export POSTGIS_VERSION=3.5.0 \
        export POSTGIS_CHECKSUM=ca698a22cc2b2b3467ac4e063b43a28413f3004ddd505bdccdd74c56a647f510 \
    ;; \
    "v14" | "v15" | "v16") \
        export POSTGIS_VERSION=3.3.3 \
        export POSTGIS_CHECKSUM=74eb356e3f85f14233791013360881b6748f78081cc688ff9d6f0f673a762d13 \
    ;; \
    *) \
        echo "unexpected PostgreSQL version" && exit 1 \
    ;; \
    esac && \
    cp postgis-${POSTGIS_VERSION}.tar.gz postgis.tar.gz && \
    echo "${POSTGIS_CHECKSUM} postgis.tar.gz" | sha256sum --check && \
    mkdir postgis-src && cd postgis-src && tar xzf ../postgis.tar.gz --strip-components=1 -C .

# This is reused for pgrouting
FROM pg-build AS postgis-build-deps
# HCE/openEuler lack gdal/CGAL/OpenSceneGraph (GIS/scientific libs not packaged),
# so postgis is built WITHOUT raster (gdal) and WITHOUT SFCGAL/3D (CGAL).
# Core 2D postgis needs geos/proj/json-c (installed via openEuler repos).
RUN --mount=type=cache,target=/var/cache/yum \
    yum makecache --enablerepo=oe-everything --enablerepo=oe-epol && \
    yum install -y --allowerasing --nobest --enablerepo=oe-everything --enablerepo=oe-epol \
    geos geos-devel proj proj-devel json-c json-c-devel boost-devel protobuf-c-devel protobuf-c-compiler libxslt \
    && true

FROM postgis-build-deps AS postgis-build
COPY --from=postgis-src /ext-src/ /ext-src/
# SFCGAL build skipped (HCE/openEuler lack CGAL/OpenSceneGraph); postgis built
# without 3D/SFCGAL. gdal absent -> raster disabled automatically by configure.
WORKDIR /ext-src/postgis-src
RUN ./autogen.sh && \
    ./configure --without-raster && \
    # postgis 3.5.0's --without-raster doesn't remove raster references from
    # utils/Makefile (line 71), which calls 'make -C ../raster/rt_pg rtpostgis_upgrade.sql'.
    # With make -j4, the cpp preprocessing of rtpostgis_upgrade.sql.in has a race
    # condition (one job reads before another finishes writing). Using -j1 for
    # the build step eliminates the race. Postgis is ~2min at j4, ~3min at j1,
    # negligible impact on the overall 38min build. Install steps are file copies,
    # safe to parallelize.
    make -j1 && \
    make -j ${BUILD_JOBS} install && \
    make staged-install && \
    cd extensions/postgis && \
    make clean && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/postgis.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/postgis_tiger_geocoder.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/postgis_topology.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/address_standardizer.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/address_standardizer_data_us.control && \
    mkdir -p /extensions/postgis && \
    cp /usr/local/pgsql/share/extension/postgis.control /extensions/postgis && \
    cp /usr/local/pgsql/share/extension/postgis_tiger_geocoder.control /extensions/postgis && \
    cp /usr/local/pgsql/share/extension/postgis_topology.control /extensions/postgis && \
    cp /usr/local/pgsql/share/extension/address_standardizer.control /extensions/postgis && \
    cp /usr/local/pgsql/share/extension/address_standardizer_data_us.control /extensions/postgis

#########################################################################################
#
# Layer "pgrouting-build"
# Build pgrouting. Note: This depends on the postgis-build-deps layer built above
#
#########################################################################################

# Uses versioned libraries, i.e. libpgrouting-3.4
# and may introduce function signature changes between releases
# i.e. release 3.5.0 has new signature for pg_dijkstra function
#
# Use new version only for v17
# last release v3.6.2 - Mar 30, 2024
FROM build-deps AS pgrouting-src
ARG DEBIAN_VERSION=bookworm
ARG PG_VERSION
WORKDIR /ext-src
COPY 3rd/pgrouting-3.6.2.tar.gz /ext-src
COPY 3rd/pgrouting-3.4.2.tar.gz /ext-src
RUN case "${PG_VERSION:?}" in \
    "v17") \
        export PGROUTING_VERSION=3.6.2 \
        export PGROUTING_CHECKSUM=f4a1ed79d6f714e52548eca3bb8e5593c6745f1bde92eb5fb858efd8984dffa2 \
    ;; \
    "v14" | "v15" | "v16") \
        export PGROUTING_VERSION=3.4.2 \
        export PGROUTING_CHECKSUM=cac297c07d34460887c4f3b522b35c470138760fe358e351ad1db4edb6ee306e \
    ;; \
    *) \
        echo "unexpected PostgreSQL version" && exit 1 \
    ;; \
    esac && \
    cp pgrouting-${PGROUTING_VERSION}.tar.gz pgrouting.tar.gz && \
    echo "${PGROUTING_CHECKSUM} pgrouting.tar.gz" | sha256sum --check && \
    mkdir pgrouting-src && cd pgrouting-src && tar xzf ../pgrouting.tar.gz --strip-components=1 -C .

FROM postgis-build-deps AS pgrouting-build
COPY --from=pgrouting-src /ext-src/ /ext-src/
WORKDIR /ext-src/pgrouting-src
RUN mkdir build && cd build && \
    cmake -GNinja -DCMAKE_BUILD_TYPE=Release .. && \
    ninja -j ${BUILD_JOBS} && \
    ninja -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pgrouting.control

#########################################################################################
#
# Layer "plv8-build"
# Build plv8
#
#########################################################################################
FROM build-deps AS plv8-src
ARG PG_VERSION
WORKDIR /ext-src

COPY compute/patches/plv8* ./
COPY code/plv8 ./plv8-src
# Pre-populate v8-cmake (plv8's git submodule) so `make v8` doesn't try
# to `git submodule update --init` from GitHub (unreachable in CI).
COPY code/v8-cmake ./plv8-src/deps/v8-cmake

# plv8 3.2.3 supports v17
# last release v3.2.3 - Sep 7, 2024
#
# clone the repo (not release tarball) so we can apply version-specific patches;
# v8-cmake (plv8's submodule) is pre-populated above — `make v8` builds V8 from it
#
# Use v3.2.3 for all PG versions (unified version, per build config decision)
RUN case "${PG_VERSION:?}" in \
    "v17") \
        export PLV8_TAG=v3.2.3 \
    ;; \
    "v14" | "v15" | "v16") \
        export PLV8_TAG=v3.2.3 \
    ;; \
    *) \
        echo "unexpected PostgreSQL version" && exit 1 \
    ;; \
    esac && \
    cd plv8-src && \
    patch -p1 < /ext-src/plv8_v3.2.3.patch

# Step 1: Build the vendored V8 engine. It doesn't depend on PostgreSQL, so use
# 'build-deps' as the base. This enables caching and avoids unnecessary rebuilds.
# (The V8 engine takes a very long time to build)
FROM build-deps AS plv8-build
ARG PG_VERSION
WORKDIR /ext-src/plv8-src
# ninja is pip-installed in build-deps (inherited here); ncurses-devel/binutils/
# clang to be verified in EulerOS 2.0SP9.
RUN --mount=type=cache,target=/var/cache/yum \
    yum makecache && \
    yum install -y --allowerasing --nobest python3-devel ncurses-devel binutils clang \
    && true
COPY --from=plv8-src /ext-src/ /ext-src/
# Redirect plv8's `v8-cmake` git submodule URL to the pre-populated local copy
# (see plv8-src stage) so any `git submodule update` never hits GitHub.
RUN git config --global url."file:///ext-src/plv8-src/deps/v8-cmake".insteadOf "https://github.com/bnoordhuis/v8-cmake.git"
RUN make DOCKER=1 -j ${BUILD_JOBS} v8

# Step 2: Build the PostgreSQL-dependent parts
COPY --from=pg-build /usr/local/pgsql /usr/local/pgsql
ENV PATH="/usr/local/pgsql/bin:$PATH"
RUN \
    # generate and copy upgrade scripts
    make generate_upgrades && \
    cp upgrade/* /usr/local/pgsql/share/extension/ && \
    make DOCKER=1 -j ${BUILD_JOBS} install && \
    rm -rf /plv8-* && \
    find /usr/local/pgsql/ -name "plv8-*.so" | xargs strip && \
    # don't break computes with installed old version of plv8
    # plv8 is unified to v3.2.3 for all PG versions (build config decision):
    # the built artifact is plv8-3.2.3.so, and we create legacy symlinks on top.
    cd /usr/local/pgsql/lib/ && \
    case "${PG_VERSION:?}" in \
    "v17") \
        ln -s plv8-3.2.3.so plv8-3.1.8.so && \
        ln -s plv8-3.2.3.so plv8-3.1.5.so && \
        ln -s plv8-3.2.3.so plv8-3.1.10.so \
    ;; \
    "v14" | "v15" | "v16") \
        ln -s plv8-3.2.3.so plv8-3.1.5.so && \
        ln -s plv8-3.2.3.so plv8-3.1.8.so && \
        ln -s plv8-3.2.3.so plv8-3.1.10.so \
    ;; \
    esac && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/plv8.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/plcoffee.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/plls.control

#########################################################################################
#
# Layer "h3-pg-build"
# Build h3_pg
#
#########################################################################################
FROM build-deps AS h3-pg-src
ARG PG_VERSION
WORKDIR /ext-src

# not version-specific
# last release v4.1.0 - Jan 18, 2023
RUN mkdir -p /h3/usr/ && \
    wget --no-check-certificate https://cmc-lfg-artifactory.cmc.tools.huawei.com/artifactory/cbu-common-general/h3/4.2.0/v4.2.0.tar.gz -O h3.tar.gz && \
    mkdir h3-src && cd h3-src && tar xzf ../h3.tar.gz --strip-components=1 -C .

# not version-specific
# last release v4.1.3 - Jul 26, 2023
WORKDIR /ext-src
RUN wget --no-check-certificate https://cmc-lfg-artifactory.cmc.tools.huawei.com/artifactory/cbu-common-general/h3-pg/4.2.3/v4.2.3.tar.gz -O h3-pg.tar.gz && \
    mkdir h3-pg-src && cd h3-pg-src && tar xzf ../h3-pg.tar.gz --strip-components=1 -C .

FROM pg-build AS h3-pg-build
COPY --from=h3-pg-src /ext-src/ /ext-src/
WORKDIR /ext-src/h3-src
RUN mkdir build && cd build && \
    cmake .. -GNinja -DBUILD_BENCHMARKS=0 -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_FUZZERS=0 -DBUILD_FILTERS=0 -DBUILD_GENERATORS=0 -DBUILD_TESTING=0 \
    && ninja -j ${BUILD_JOBS} && \
    DESTDIR=/h3 ninja install && \
    cp -R /h3/usr / && \
    rm -rf build

WORKDIR /ext-src/h3-pg-src
RUN mkdir -p build && cd build && \
    cmake .. -DFETCHCONTENT_SOURCE_DIR_H3=/ext-src/h3-src -DFETCHCONTENT_FULLY_DISCONNECTED=ON && \
    cd .. && \
    make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/h3.control && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/h3_postgis.control

#########################################################################################
#
# Layer "postgresql-unit-build"
# compile unit extension
#
#########################################################################################
FROM build-deps AS postgresql-unit-src
ARG PG_VERSION

# not version-specific
# last release 7.9 - Sep 15, 2024
WORKDIR /ext-src
COPY 3rd/postgresql-unit-7.9.tar.gz /ext-src
RUN mv postgresql-unit-7.9.tar.gz postgresql-unit.tar.gz && \
    echo "e46de6245dcc8b2c2ecf29873dbd43b2b346773f31dd5ce4b8315895a052b456 postgresql-unit.tar.gz" | sha256sum --check && \
    mkdir postgresql-unit-src && cd postgresql-unit-src && tar xzf ../postgresql-unit.tar.gz --strip-components=1 -C .

FROM pg-build AS postgresql-unit-build
COPY --from=postgresql-unit-src /ext-src/ /ext-src/
WORKDIR /ext-src/postgresql-unit-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    # unit extension's "create extension" script relies on absolute install path to fill some reference tables.
    # We move the extension from '/usr/local/pgsql/' to '/usr/local/'  after it is build. So we need to adjust the path.
    # This one-liner removes pgsql/ part of the path.
    # NOTE: Other extensions that rely on MODULEDIR variable after building phase will need the same fix.
    find /usr/local/pgsql/share/extension/ -name "unit*.sql" -print0 | xargs -0 sed -i "s|pgsql/||g" && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/unit.control

#########################################################################################
#
# Layer "pgvector-build"
# compile pgvector extension
#
#########################################################################################
FROM build-deps AS pgvector-src
ARG PG_VERSION

WORKDIR /ext-src
COPY compute/patches/pgvector.patch .
COPY code/pgvector ./pgvector-src

# By default, pgvector Makefile uses `-march=native`. We don't want that,
# because we build the images on different machines than where we run them.
# Pass OPTFLAGS="" to remove it.
#
# vector >0.7.4 supports v17
# last release v0.8.0 - Oct 30, 2024
RUN cd pgvector-src && \
    patch -p1 < /ext-src/pgvector.patch

FROM pg-build AS pgvector-build
COPY --from=pgvector-src /ext-src/ /ext-src/
WORKDIR /ext-src/pgvector-src
RUN make -j ${BUILD_JOBS} OPTFLAGS="" && \
    make -j ${BUILD_JOBS} OPTFLAGS="" install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/vector.control

#########################################################################################
#
# Layer "pg_textsearch-src"
# pg_textsearch (local clone, pre-tarred into 3rd/tarballs/). Pure C, PGXS build.
#
#########################################################################################
FROM build-deps AS pg_textsearch-src
ARG PG_VERSION
WORKDIR /ext-src
COPY /code/pg_textsearch ./pg_textsearch-src

FROM pg-build AS pg_textsearch-build
COPY --from=pg_textsearch-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_textsearch-src
RUN make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pg_textsearch.control

#########################################################################################
#
# Layer "pgjwt-build"
# compile pgjwt extension
#
#########################################################################################
FROM build-deps AS pgjwt-src
ARG PG_VERSION

# not version-specific
# doesn't use releases, last commit f3d82fd - Mar 2, 2023
WORKDIR /ext-src
COPY /code/pgjwt ./pgjwt-src

FROM pg-build AS pgjwt-build
COPY --from=pgjwt-src /ext-src/ /ext-src/
WORKDIR /ext-src/pgjwt-src
RUN make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pgjwt.control

#########################################################################################
#
# Layer "hypopg-build"
# compile hypopg extension
#
#########################################################################################
FROM build-deps AS hypopg-src
ARG PG_VERSION

# HypoPG 1.4.1 supports v17
# last release 1.4.1 - Apr 28, 2024
WORKDIR /ext-src
COPY /code/hypopg ./hypopg-src

FROM pg-build AS hypopg-build
COPY --from=hypopg-src /ext-src/ /ext-src/
WORKDIR /ext-src/hypopg-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/hypopg.control

#########################################################################################
#
# Layer "online_advisor-build"
# compile online_advisor extension
#
#########################################################################################
FROM build-deps AS online_advisor-src
ARG PG_VERSION

# online_advisor supports all Postgres version starting from PG14, but prior to PG17 has to be included in preload_shared_libraries
# last release 1.0 - May 15, 2025
WORKDIR /ext-src
COPY /code/online_advisor ./online_advisor-src
RUN case "${PG_VERSION:?}" in \
    "v17") \
        ;; \
    *) \
        echo "skipping the version of online_advistor for $PG_VERSION" && exit 0 \
        ;; \
    esac

FROM pg-build AS online_advisor-build
COPY --from=online_advisor-src /ext-src/ /ext-src/
WORKDIR /ext-src/
RUN if [ -d online_advisor-src ]; then \
	    cd online_advisor-src && \
        make -j install && \
        echo 'trusted = true' >> /usr/local/pgsql/share/extension/online_advisor.control; \
    fi

#########################################################################################
#
# Layer "pg_hashids-build"
# compile pg_hashids extension
#
#########################################################################################
FROM build-deps AS pg_hashids-src
ARG PG_VERSION

# not version-specific
# last release v1.2.1 -Jan 12, 2018
WORKDIR /ext-src
COPY /code/pg_hashids ./pg_hashids-src

FROM pg-build AS pg_hashids-build
COPY --from=pg_hashids-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_hashids-src
RUN make -j ${BUILD_JOBS} USE_PGXS=1 && \
    make -j ${BUILD_JOBS} install USE_PGXS=1 && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pg_hashids.control

#########################################################################################
#
# Layer "rum-build"
# compile rum extension
#
#########################################################################################
FROM build-deps AS rum-src
ARG PG_VERSION

WORKDIR /ext-src
COPY compute/patches/rum.patch .
COPY 3rd/rum-cb1edffc57736cd2a4455f8d0feab0d69928da25.tar.gz ./

# supports v17 since https://github.com/postgrespro/rum/commit/cb1edffc57736cd2a4455f8d0feab0d69928da25
# doesn't use releases since 1.3.13 - Sep 19, 2022
# use latest commit from the master branch
RUN mv rum-cb1edffc57736cd2a4455f8d0feab0d69928da25.tar.gz rum.tar.gz && \
    echo "65e0a752e99f4c3226400c9b899f997049e93503db8bf5c8072efa136d32fd83 rum.tar.gz" | sha256sum --check && \
    mkdir rum-src && cd rum-src && tar xzf ../rum.tar.gz --strip-components=1 -C . && \
    patch -p1 < /ext-src/rum.patch

FROM pg-build AS rum-build
COPY --from=rum-src /ext-src/ /ext-src/
WORKDIR /ext-src/rum-src
RUN make -j ${BUILD_JOBS} USE_PGXS=1 && \
    make -j ${BUILD_JOBS} install USE_PGXS=1 && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/rum.control

#########################################################################################
#
# Layer "pgtap-build"
# compile pgTAP extension
#
#########################################################################################
FROM build-deps AS pgtap-src
ARG PG_VERSION

# pgtap 1.3.3 supports v17
# last release v1.3.3 - Apr 8, 2024
WORKDIR /ext-src
COPY code/pgtap ./pgtap-src

FROM pg-build AS pgtap-build
COPY --from=pgtap-src /ext-src/ /ext-src/
WORKDIR /ext-src/pgtap-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pgtap.control

#########################################################################################
#
# Layer "ip4r-build"
# compile ip4r extension
#
#########################################################################################
FROM build-deps AS ip4r-src
ARG PG_VERSION

# not version-specific
# last release v2.4.2 - Jul 29, 2023
WORKDIR /ext-src
COPY code/ip4r ./ip4r-src

FROM pg-build AS ip4r-build
COPY --from=ip4r-src /ext-src/ /ext-src/
WORKDIR /ext-src/ip4r-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/ip4r.control

#########################################################################################
#
# Layer "prefix-build"
# compile Prefix extension
#
#########################################################################################
FROM build-deps AS prefix-src
ARG PG_VERSION

# not version-specific
# last release v1.2.10  - Jul 5, 2023
WORKDIR /ext-src
COPY code/prefix ./prefix-src

FROM pg-build AS prefix-build
COPY --from=prefix-src /ext-src/ /ext-src/
WORKDIR /ext-src/prefix-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/prefix.control

#########################################################################################
#
# Layer "hll-build"
# compile hll extension
#
#########################################################################################
FROM build-deps AS hll-src
ARG PG_VERSION

# not version-specific
# last release v2.18 - Aug 29, 2023
WORKDIR /ext-src
COPY code/postgresql-hll ./hll-src

FROM pg-build AS hll-build
COPY --from=hll-src /ext-src/ /ext-src/
WORKDIR /ext-src/hll-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/hll.control

#########################################################################################
#
# Layer "plpgsql_check-build"
# compile plpgsql_check extension
#
#########################################################################################
FROM build-deps AS plpgsql_check-src
ARG PG_VERSION

# plpgsql_check v2.7.11 supports v17
# last release v2.7.11 - Sep 16, 2024
WORKDIR /ext-src
COPY code/plpgsql_check ./plpgsql_check-src

FROM pg-build AS plpgsql_check-build
COPY --from=plpgsql_check-src /ext-src/ /ext-src/
WORKDIR /ext-src/plpgsql_check-src
RUN make -j ${BUILD_JOBS} USE_PGXS=1 && \
    make -j ${BUILD_JOBS} install USE_PGXS=1 && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/plpgsql_check.control

#########################################################################################
#
# Layer "timescaledb-build"
# compile timescaledb extension
#
#########################################################################################
FROM build-deps AS timescaledb-src
ARG PG_VERSION

WORKDIR /ext-src
COPY code/timescale ./timescaledb-src
RUN case "${PG_VERSION:?}" in \
      "v14" | "v15") \
        export TIMESCALEDB_VERSION=2.10.1 \
        export TIMESCALEDB_CHECKSUM=6fca72a6ed0f6d32d2b3523951ede73dc5f9b0077b38450a029a5f411fdb8c73 \
        ;; \
      "v16") \
        export TIMESCALEDB_VERSION=2.13.0 \
        export TIMESCALEDB_CHECKSUM=584a351c7775f0e067eaa0e7277ea88cab9077cc4c455cbbf09a5d9723dce95d \
        ;; \
      "v17") \
        export TIMESCALEDB_VERSION=2.17.1 \
        export TIMESCALEDB_CHECKSUM=6277cf43f5695e23dae1c5cfeba00474d730b66ed53665a84b787a6bb1a57e28 \
        ;; \
    esac

FROM pg-build AS timescaledb-build
COPY --from=timescaledb-src /ext-src/ /ext-src/
WORKDIR /ext-src/timescaledb-src
RUN ./bootstrap -DSEND_TELEMETRY_DEFAULT:BOOL=OFF -DUSE_TELEMETRY:BOOL=OFF -DAPACHE_ONLY:BOOL=ON -DCMAKE_BUILD_TYPE=Release && \
    cd build && \
    make -j ${BUILD_JOBS} && \
    make install -j ${BUILD_JOBS} && \
    echo "trusted = true" >> /usr/local/pgsql/share/extension/timescaledb.control

#########################################################################################
#
# Layer "pg_hint_plan-build"
# compile pg_hint_plan extension
#
#########################################################################################
FROM build-deps AS pg_hint_plan-src
ARG PG_VERSION

# version-specific, has separate releases for each version
WORKDIR /ext-src
COPY code/pg_hint_plan ./pg_hint_plan-src
RUN case "${PG_VERSION:?}" in \
      "v14") \
        export PG_HINT_PLAN_VERSION=14_1_4_1 \
        export PG_HINT_PLAN_CHECKSUM=c3501becf70ead27f70626bce80ea401ceac6a77e2083ee5f3ff1f1444ec1ad1 \
        ;; \
      "v15") \
        export PG_HINT_PLAN_VERSION=15_1_5_0 \
        export PG_HINT_PLAN_CHECKSUM=564cbbf4820973ffece63fbf76e3c0af62c4ab23543142c7caaa682bc48918be \
        ;; \
      "v16") \
        export PG_HINT_PLAN_VERSION=16_1_6_0 \
        export PG_HINT_PLAN_CHECKSUM=fc85a9212e7d2819d4ae4ac75817481101833c3cfa9f0fe1f980984e12347d00 \
        ;; \
      "v17") \
        export PG_HINT_PLAN_VERSION=17_1_7_0 \
        export PG_HINT_PLAN_CHECKSUM=06dd306328c67a4248f48403c50444f30959fb61ebe963248dbc2afb396fe600 \
        ;; \
      *) \
        echo "Export the valid PG_HINT_PLAN_VERSION variable" && exit 1 \
        ;; \
    esac

FROM pg-build AS pg_hint_plan-build
ARG PG_VERSION
COPY --from=pg_hint_plan-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_hint_plan-src
# Only v17 has a release tag (REL17_1_7_0) in the codehub fork.
# For v14/v15/v16, skip — no release tag available and no patch exists.
RUN if [ "${PG_VERSION}" = "v17" ]; then \
      make -j ${BUILD_JOBS} && \
      make install -j ${BUILD_JOBS} && \
      echo "trusted = true" >> /usr/local/pgsql/share/extension/pg_hint_plan.control; \
    else \
      echo "pg_hint_plan: skipping build for ${PG_VERSION} (no release tag available)"; \
    fi


#########################################################################################
#
# Layer "pg_cron-build"
# compile pg_cron extension
#
#########################################################################################
FROM build-deps AS pg_cron-src
ARG PG_VERSION

# This is an experimental extension that we do not support on prod yet.
# !Do not remove!
# We set it in shared_preload_libraries and computes will fail to start if library is not found.
WORKDIR /ext-src
COPY compute/patches/pg_cron.patch .
COPY code/pg_cron ./pg_cron-src
RUN patch -p2 < /ext-src/pg_cron.patch

FROM pg-build AS pg_cron-build
COPY --from=pg_cron-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_cron-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pg_cron.control

#########################################################################################
#
# Layer "rdkit-build"
# compile rdkit extension
#
#########################################################################################
FROM build-deps AS rdkit-src
ARG PG_VERSION

# rdkit Release_2024_09_1 supports v17
# last release Release_2024_09_1 - Sep 27, 2024
#
# Use new version only for v17
# because Release_2024_09_1 has some backward incompatible changes
# https://github.com/rdkit/rdkit/releases/tag/Release_2024_09_1

WORKDIR /ext-src
COPY code/rdkit_Release_2024_09_1 ./rdkit-src
RUN case "${PG_VERSION:?}" in \
    "v17") \
        export RDKIT_VERSION=Release_2024_09_1 \
        export RDKIT_CHECKSUM=034c00d6e9de323506834da03400761ed8c3721095114369d06805409747a60f \
    ;; \
    "v14" | "v15" | "v16") \
        export RDKIT_VERSION=Release_2023_03_3 \
        export RDKIT_CHECKSUM=bdbf9a2e6988526bfeb8c56ce3cdfe2998d60ac289078e2215374288185e8c8d \
    ;; \
    *) \
        echo "unexpected PostgreSQL version" && exit 1 \
    ;; \
    esac

FROM pg-build AS rdkit-build
# TODO(euler): verify eigen3-devel / boost-devel in EulerOS 2.0SP9 (Debian used
# versioned libboost-1.74 sub-packages; EulerOS boost-devel covers them all).
RUN --mount=type=cache,target=/var/cache/yum \
    yum makecache --enablerepo=oe-everything --enablerepo=oe-epol && \
    yum install -y --allowerasing --nobest --enablerepo=oe-everything --enablerepo=oe-epol boost-devel eigen3-devel \
    && true

COPY --from=rdkit-src /ext-src/ /ext-src/
COPY 3rd/Catch2-3.4.0.tar.gz /ext-src/
WORKDIR /ext-src/rdkit-src

# XXX: /usr/local/pgsql/bin is already in PATH, and that should be enough to find
# pg_config. For some reason the rdkit cmake script doesn't work with just that,
# however. By also adding /usr/local/pgsql, it works, which is weird because there
# are no executables in that directory.
ENV PATH="/usr/local/pgsql:$PATH"
RUN tar xzf /ext-src/Catch2-3.4.0.tar.gz -C /ext-src && \
    rm -f /ext-src/rdkit-src/External/CoordGen/*.tar.gz && \
    rm -f /ext-src/rdkit-src/External/AvalonTools/*.tar.gz && \
    rm -f /ext-src/rdkit-src/External/INCHI-API/*.zip && \
    echo "[rdkit] BUILD_JOBS=${BUILD_JOBS:-2}" && \
    # openEuler boost-devel lacks BoostConfig.cmake; drop CONFIG mode so cmake
    # uses FindBoost.cmake (module) to find boost headers+libs.
    sed -i '/find_package(Boost/s/ CONFIG)/)/' CMakeLists.txt && \
    cmake \
        -D FETCHCONTENT_SOURCE_DIR_CATCH2=/ext-src/Catch2-3.4.0 \
        -D FETCHCONTENT_FULLY_DISCONNECTED=ON \
        -D RDK_BUILD_CAIRO_SUPPORT=OFF \
        -D RDK_BUILD_INCHI_SUPPORT=OFF \
        -D RDK_BUILD_AVALON_SUPPORT=OFF \
        -D RDK_BUILD_PYTHON_WRAPPERS=OFF \
        -D RDK_BUILD_DESCRIPTORS3D=OFF \
        -D RDK_BUILD_FREESASA_SUPPORT=OFF \
        -D RDK_BUILD_COORDGEN_SUPPORT=OFF \
        -D RDK_BUILD_MAEPARSER_SUPPORT=OFF \
        -D RDK_BUILD_PUBCHEMSHAPE_SUPPORT=OFF \
        -D RDK_BUILD_MOLINTERCHANGE_SUPPORT=OFF \
        -D RDK_BUILD_YAEHMOP_SUPPORT=OFF \
        -D RDK_BUILD_STRUCTCHECKER_SUPPORT=OFF \
        -D RDK_TEST_MULTITHREADED=OFF \
        -D RDK_BUILD_CPP_TESTS=OFF \
        -D RDK_USE_URF=OFF \
        -D RDK_BUILD_PGSQL=ON \
        -D RDK_PGSQL_STATIC=ON \
        -D PostgreSQL_CONFIG=pg_config \
        -D PostgreSQL_INCLUDE_DIR=`pg_config --includedir` \
        -D PostgreSQL_TYPE_INCLUDE_DIR=`pg_config --includedir-server` \
        -D PostgreSQL_LIBRARY_DIR=`pg_config --libdir` \
        -D RDK_INSTALL_INTREE=OFF \
        -D RDK_INSTALL_COMIC_FONTS=OFF \
        -D RDK_BUILD_FREETYPE_SUPPORT=OFF \
        -D Boost_NO_BOOST_CMAKE=ON \
        -D CMAKE_BUILD_TYPE=Release \
        -D FETCHCONTENT_SOURCE_DIR_CATCH2=/ext-src/Catch2-3.4.0 \
        -D FETCHCONTENT_FULLY_DISCONNECTED=ON \
        -GNinja \
        . && \
    ninja -j ${BUILD_JOBS} && \
    ninja -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/rdkit.control

#########################################################################################
#
# Layer "pg_uuidv7-build"
# compile pg_uuidv7 extension
#
#########################################################################################
FROM build-deps AS pg_uuidv7-src
ARG PG_VERSION

# not version-specific
# last release v1.6.0 - Oct 9, 2024
WORKDIR /ext-src
COPY code/pg_uuidv7 ./pg_uuidv7-src

FROM pg-build AS pg_uuidv7-build
COPY --from=pg_uuidv7-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_uuidv7-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pg_uuidv7.control

#########################################################################################
#
# Layer "pg_roaringbitmap-build"
# compile pg_roaringbitmap extension
#
#########################################################################################
FROM build-deps AS pg_roaringbitmap-src
ARG PG_VERSION

# not version-specific
# last release v0.5.4 - Jun 28, 2022
WORKDIR /ext-src
COPY code/pg_roaringbitmap ./pg_roaringbitmap-src

FROM pg-build AS pg_roaringbitmap-build
COPY --from=pg_roaringbitmap-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_roaringbitmap-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/roaringbitmap.control

#########################################################################################
#
# Layer "pg_semver-build"
# compile pg_semver extension
#
#########################################################################################
FROM build-deps AS pg_semver-src
ARG PG_VERSION

# Release 0.40.0 breaks backward compatibility with previous versions
# see release note https://github.com/theory/pg-semver/releases/tag/v0.40.0
# Use new version only for v17
#
# last release v0.40.0 - Jul 22, 2024
WORKDIR /ext-src
COPY code/pg-semver ./pg_semver-src
RUN case "${PG_VERSION:?}" in \
    "v17") \
        export SEMVER_VERSION=0.40.0 \
        export SEMVER_CHECKSUM=3e50bcc29a0e2e481e7b6d2bc937cadc5f5869f55d983b5a1aafeb49f5425cfc \
    ;; \
    "v14" | "v15" | "v16") \
        export SEMVER_VERSION=0.32.1 \
        export SEMVER_CHECKSUM=fbdaf7512026d62eec03fad8687c15ed509b6ba395bff140acd63d2e4fbe25d7 \
    ;; \
    *) \
        echo "unexpected PostgreSQL version" && exit 1 \
    ;; \
    esac

FROM pg-build AS pg_semver-build
COPY --from=pg_semver-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_semver-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/semver.control

#########################################################################################
#
# Layer "build-deps with Rust toolchain installed"
#
#########################################################################################
FROM build-deps AS build-deps-with-cargo
ARG CARGO_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_JOBS:-4}

ENV HOME=/home/nonroot
ENV PATH="/home/nonroot/.cargo/bin:$PATH"
##涓存椂璁剧疆鐜鍙橀噺
ENV RUSTUP_UPDATE_ROOT=http://rust.inhuawei.com/rustup-static/rustup
ENV RUSTUP_DIST_SERVER=http://rust.inhuawei.com/rustup-static

USER nonroot
WORKDIR /home/nonroot

# See comment on the top of the file regading `echo` and `\n`
RUN echo -e "--retry-connrefused\n--connect-timeout 15\n--retry 5\n--max-time 300\n" > /home/nonroot/.curlrc

RUN curl -sSfO http://rust.inhuawei.com/rustup-static/rustup-init.sh && \
    chmod +x rustup-init.sh && \
    ./rustup-init.sh -y --no-modify-path --profile minimal --default-toolchain stable && \
    rm rustup-init.sh

# Configure cargo to use Huawei internal mirror for crates.io
RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml

# Restore cached cargo registry, installed binaries, and git checkouts from
# CloudBuild binary cache (EFS). On first build, these dirs only contain
# .gitkeep files → effectively a no-op. On subsequent builds, they contain
# the full cargo registry + cargo-pgrx binaries → skips ~5-10 min of downloads
# and cargo-pgrx compilations. Extracted post-build by build.sh.
COPY --chown=nonroot build-cache/cargo/.cargo/registry/ /home/nonroot/.cargo/registry/
COPY --chown=nonroot build-cache/cargo/.cargo/bin/ /home/nonroot/.cargo/bin/
COPY --chown=nonroot build-cache/cargo/.cargo/git/ /home/nonroot/.cargo/git/

#########################################################################################
#
# Layer "cargo-cache-collector"
# Lightweight stage that installs cargo-pgrx 0.16.1 to populate the cargo registry
# with shared crates. build.sh extracts .cargo/ from this stage for CloudBuild
# binary cache persistence. Does NOT depend on pg-build → fast to build/extract.
# On subsequent builds, cached .cargo/bin/cargo-pgrx → skips ~3 min compilation.
#
#########################################################################################
FROM build-deps-with-cargo AS cargo-cache-collector
ARG CARGO_JOBS=4
RUN CARGO_BUILD_JOBS="${CARGO_JOBS:-2}" cargo install --locked --version 0.16.1 cargo-pgrx
FROM pg-build AS pg-build-with-cargo
ARG PG_VERSION
ARG CARGO_JOBS=4

ENV HOME=/home/nonroot
ENV PATH="/home/nonroot/.cargo/bin:$PATH"
ENV CARGO_BUILD_JOBS=${CARGO_JOBS:-4}
# Set rustup mirrors for offline CI (env vars don't propagate via COPY --from)
ENV RUSTUP_UPDATE_ROOT=http://rust.inhuawei.com/rustup-static/rustup
ENV RUSTUP_DIST_SERVER=http://rust.inhuawei.com/rustup-static
USER nonroot
WORKDIR /home/nonroot

COPY --from=build-deps-with-cargo /home/nonroot /home/nonroot

#########################################################################################
#
# Layer "rust extensions"
# This layer is used to build `pgrx` deps
#
#########################################################################################
FROM pg-build-with-cargo AS rust-extensions-build
ARG PG_VERSION

RUN \
    case "${PG_VERSION:?}" in \
        'v17') \
            echo 'v17 is not supported yet by pgrx. Quit' && exit 0;; \
    esac && \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo install --locked --version 0.11.3 cargo-pgrx && \
    /bin/bash -c 'cargo pgrx init --pg${PG_VERSION:1}=/usr/local/pgsql/bin/pg_config'

USER root

#########################################################################################
#
# Layer "rust extensions pgrx12"
#
# pgrx started to support Postgres 17 since version 12,
# but some older extension aren't compatible with it.
# This layer should be used as a base for new pgrx extensions,
# and eventually get merged with `rust-extensions-build`
#
#########################################################################################
FROM pg-build-with-cargo AS rust-extensions-build-pgrx12
ARG PG_VERSION

RUN \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo install --locked --version 0.12.9 cargo-pgrx && \
    /bin/bash -c 'cargo pgrx init --pg${PG_VERSION:1}=/usr/local/pgsql/bin/pg_config'

USER root

#########################################################################################
#
# Layer "rust extensions pgrx14"
#
# Version 14 is now required by a few
# This layer should be used as a base for new pgrx extensions,
# and eventually get merged with `rust-extensions-build`
#
#########################################################################################
FROM pg-build-with-cargo AS rust-extensions-build-pgrx14
ARG PG_VERSION

RUN \
    echo "[pgrx14] CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}" && \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" RUST_BACKTRACE=full cargo install --locked --version 0.14.1 cargo-pgrx && \
    /bin/bash -c 'cargo pgrx init --pg${PG_VERSION:1}=/usr/local/pgsql/bin/pg_config'

USER root

#########################################################################################
#
# Layers "pg-onnx-build" and "pgrag-build"
# Compile "pgrag" extensions
#
#########################################################################################

FROM build-deps AS pgrag-src
ARG PG_VERSION
WORKDIR /ext-src
COPY compute/patches/onnxruntime.patch .
COPY 3rd/onnxruntime-1.18.1.tar.gz ./
COPY 3rd/pgrag-0.1.2.tar.gz ./

RUN mv onnxruntime-1.18.1.tar.gz  onnxruntime.tar.gz && \
    mkdir onnxruntime-src && cd onnxruntime-src && tar xzf ../onnxruntime.tar.gz --strip-components=1 -C . && \
    patch -p1 < /ext-src/onnxruntime.patch && \
    sed -i '/URL_HASH SHA1=/d' cmake/external/onnxruntime_external_deps.cmake && \
    sed -i '/DEP_SHA1_eigen/d' cmake/external/eigen.cmake && \
    sed -i '/DEP_SHA1_fp16/s/ URL_HASH SHA1=[^ )]*//' cmake/external/xnnpack.cmake cmake/onnxruntime_providers_coreml.cmake && \
    echo "#nothing to test here" > neon-test.sh

RUN mv pgrag-0.1.2.tar.gz pgrag.tar.gz &&  \
    echo "7361654ea24f08cbb9db13c2ee1c0fe008f6114076401bb871619690dafc5225 pgrag.tar.gz" | sha256sum --check && \
    mkdir pgrag-src && cd pgrag-src && tar xzf ../pgrag.tar.gz --strip-components=1 -C .

FROM rust-extensions-build-pgrx14 AS pgrag-build
COPY --from=pgrag-src /ext-src/ /ext-src/

COPY 3rd/abseil-cpp-20240116.0.zip /ext-src/onnxruntime-src/mirror/github.com/abseil/abseil-cpp/archive/refs/tags/20240116.0.zip
COPY 3rd/date-3.0.1.zip /ext-src/onnxruntime-src/mirror/github.com/HowardHinnant/date/archive/refs/tags/v3.0.1.zip
COPY 3rd/nsync-1.26.0.zip /ext-src/onnxruntime-src/mirror/github.com/google/nsync/archive/refs/tags/1.26.0.zip
COPY 3rd/flatbuffers-23.5.26.zip /ext-src/onnxruntime-src/mirror/github.com/google/flatbuffers/archive/refs/tags/v23.5.26.zip
COPY 3rd/onnx-1.16.0.zip /ext-src/onnxruntime-src/mirror/github.com/onnx/onnx/archive/refs/tags/v1.16.0.zip
COPY 3rd/wil-1.0.230629.1.zip /ext-src/onnxruntime-src/mirror/github.com/microsoft/wil/archive/refs/tags/v1.0.230629.1.zip
COPY 3rd/GSL-4.0.0.zip /ext-src/onnxruntime-src/mirror/github.com/microsoft/GSL/archive/refs/tags/v4.0.0.zip
COPY 3rd/SafeInt-3.0.28.zip /ext-src/onnxruntime-src/mirror/github.com/dcleblanc/SafeInt/archive/refs/tags/3.0.28.zip
COPY 3rd/utf8_range-72c943dea2b9240cd09efde15191e144bc7c7d38.zip /ext-src/onnxruntime-src/mirror/github.com/protocolbuffers/utf8_range/archive/72c943dea2b9240cd09efde15191e144bc7c7d38.zip
COPY 3rd/FXdiv-63058eff77e11aa15bf531df5dd34395ec3017c8.zip /ext-src/onnxruntime-src/mirror/github.com/Maratyszcza/FXdiv/archive/63058eff77e11aa15bf531df5dd34395ec3017c8.zip
COPY 3rd/psimd-072586a71b55b7f8c584153d223e95687148a900.zip /ext-src/onnxruntime-src/mirror/github.com/Maratyszcza/psimd/archive/072586a71b55b7f8c584153d223e95687148a900.zip
COPY 3rd/pthreadpool-4fe0e1e183925bf8cfa6aae24237e724a96479b8.zip /ext-src/onnxruntime-src/mirror/github.com/Maratyszcza/pthreadpool/archive/4fe0e1e183925bf8cfa6aae24237e724a96479b8.zip
COPY 3rd/cpuinfo-959002f82d7962a473d8bf301845f2af720e0aa4.zip /ext-src/onnxruntime-src/mirror/github.com/pytorch/cpuinfo/archive/959002f82d7962a473d8bf301845f2af720e0aa4.zip
COPY 3rd/XNNPACK-0da379fc4808f9601faef392352018c741c0f297.zip /ext-src/onnxruntime-src/mirror/github.com/google/XNNPACK/archive/0da379fc4808f9601faef392352018c741c0f297.zip
COPY 3rd/protoc-21.12-linux-x86_64.zip /ext-src/onnxruntime-src/mirror/github.com/protocolbuffers/protobuf/releases/download/v21.12/protoc-21.12-linux-x86_64.zip
COPY 3rd/protoc-21.12-linux-aarch_64.zip /ext-src/onnxruntime-src/mirror/github.com/protocolbuffers/protobuf/releases/download/v21.12/protoc-21.12-linux-aarch_64.zip

COPY code/protobuf_21.12 /tmp/protobuf-21.12
COPY code/re2_20220601 /tmp/re2_20220601
COPY code/mimalloc /tmp/mimalloc
COPY code/nlohmann_json /tmp/nlohmann_json
COPY code/eign_e7248b26a1ed53fa030c5c459f7ea095dfd276ac /tmp/eign_e7248b26a1ed53fa030c5c459f7ea095dfd276ac
COPY code/mp11 /tmp/mp11
COPY code/dlpack /tmp/dlpack
COPY code/FP16 /tmp/FP16

RUN --mount=type=cache,target=/var/cache/yum \
    yum makecache && yum install -y --allowerasing --nobest zip && \
    MIRROR=/ext-src/onnxruntime-src/mirror/github.com && \
    mkdir -p $MIRROR/protocolbuffers/protobuf/archive/refs/tags \
             $MIRROR/google/re2/archive/refs/tags \
             $MIRROR/microsoft/mimalloc/archive/refs/tags \
             $MIRROR/nlohmann/json/archive/refs/tags \
             $MIRROR/eigen-mirror/eigen/archive/e7248b26a1ed53fa030c5c459f7ea095dfd276ac \
             $MIRROR/boostorg/mp11/archive/refs/tags  \
             $MIRROR/dmlc/dlpack/archive/refs/tags \
             $MIRROR/Maratyszcza/FP16/archive && \
    cd /tmp && \
    zip -r $MIRROR/protocolbuffers/protobuf/archive/refs/tags/v21.12.zip protobuf-21.12 && \
    zip -r $MIRROR/google/re2/archive/refs/tags/2022-06-01.zip re2_20220601 && \
    zip -r $MIRROR/microsoft/mimalloc/archive/refs/tags/v2.1.1.zip mimalloc && \
    zip -r $MIRROR/nlohmann/json/archive/refs/tags/v3.10.5.zip nlohmann_json && \
    zip -r $MIRROR/eigen-mirror/eigen/archive/e7248b26a1ed53fa030c5c459f7ea095dfd276ac/eigen-e7248b26a1ed53fa030c5c459f7ea095dfd276ac.zip eign_e7248b26a1ed53fa030c5c459f7ea095dfd276ac && \
    zip -r $MIRROR/boostorg/mp11/archive/refs/tags/boost-1.82.0.zip mp11 && \
    zip -r $MIRROR/dmlc/dlpack/archive/refs/tags/v0.6.zip dlpack && \
    zip -r $MIRROR/Maratyszcza/FP16/archive/0a92994d729ff76a58f692d3028ca1b64b145d91.zip FP16 && \
    rm -rf /tmp/protobuf-21.12 /tmp/re2_20220601 /tmp/mimalloc /tmp/nlohmann_json /tmp/eign_e7248b26a1ed53fa030c5c459f7ea095dfd276ac /tmp/mp11 /tmp/dlpack /tmp/FP16

# Install build-time dependencies
# cmake 3.26 or higher is required, so installing it using pip.
# TODO(euler): python3 venv module may need python3-libs / python3-devel on EulerOS.
WORKDIR /ext-src/onnxruntime-src
RUN --mount=type=cache,target=/var/cache/yum \
    yum makecache && \
    yum install -y --allowerasing --nobest python3 python3-pip python3-libs && \
    true && \
    python3 -m venv venv && \
    . venv/bin/activate && \
    python3 -m pip install --index-url https://mirrors.tools.huawei.com/pypi/simple/ --trusted-host mirrors.tools.huawei.com cmake==3.30.5

RUN . venv/bin/activate && \
    ./build.sh --config Release --parallel --cmake_generator Ninja \
    --skip_submodule_sync --skip_tests --allow_running_as_root \
    --cmake_extra_defines onnxruntime_BUILD_UNIT_TESTS=OFF

# Diagnostic: extract all required static libraries from ort-sys build script
RUN echo "=== Extracting required libraries from ort-sys ===" && \
    find /ext-src/pgrag-src/lib/ort-*/ort-sys -name "build.rs" -exec grep -h 'rustc-link-lib' {} \; 2>/dev/null | sort -u && \
    echo "=== All .a files available in onnxruntime build ===" && \
    find /ext-src/onnxruntime-src/build/Linux/Release -name "*.a" -type f 2>/dev/null | sed 's|.*/lib||;s|\.a$||' | sort -u && \
    echo "=== Cross-reference: which required libs are missing? ===" && \
    for lib in clog re2 cpuinfo nsync nsync_cpp flatbuffers onnx onnx_proto protobuf protobuf-lite absl_base absl_log_severity absl_strings absl_synchronization; do \
      if [ -z "$(find /ext-src/onnxruntime-src/build/Linux/Release -name "lib${lib}.a" 2>/dev/null)" ]; then \
        echo "MISSING: lib${lib}.a"; \
      fi; \
    done

# Build missing static libraries that onnxruntime doesn't produce as separate .a files
# libclog.a - compile from source
RUN CLOG_SRC=/ext-src/onnxruntime-src/build/Linux/Release/_deps/pytorch_clog-src/deps/clog && \
    CLOG_BUILD=/ext-src/onnxruntime-src/build/Linux/Release/_deps/pytorch_clog-build && \
    gcc -c -I $CLOG_SRC/include $CLOG_SRC/src/clog.c -o $CLOG_BUILD/clog.o && \
    ar rcs $CLOG_BUILD/libclog.a $CLOG_BUILD/clog.o && \
    echo "=== Built libclog.a ===" && ls -la $CLOG_BUILD/libclog.a

# libre2.a - build from source with -fPIC for shared library linking
RUN cd /ext-src/onnxruntime-src/build/Linux/Release/_deps/re2-src && \
    g++ -std=c++11 -O3 -fPIC -c re2/*.cc util/*.cc -I. && \
    ar rcs /ext-src/onnxruntime-src/build/Linux/Release/_deps/re2-build/libre2.a *.o && \
    echo "=== Built libre2.a ===" && \
    ls -la /ext-src/onnxruntime-src/build/Linux/Release/_deps/re2-build/libre2.a

WORKDIR /ext-src/pgrag-src
ENV CARGO_TARGET_DIR=/opt/pgrx-target-0.14
RUN \
    cd exts/rag && \
    sed -i 's/pgrx = "0.14.1"/pgrx = { version = "0.14.1", features = [ "unsafe-postgres" ] }/g' Cargo.toml && \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release && \
    echo "trusted = true" >> /usr/local/pgsql/share/extension/rag.control

RUN \
    cd exts/rag_bge_small_en_v15 && \
    sed -i 's/pgrx = "0.14.1"/pgrx = { version = "0.14.1", features = [ "unsafe-postgres" ] }/g' Cargo.toml && \
    ORT_LIB_LOCATION=/ext-src/onnxruntime-src/build/Linux \
        REMOTE_ONNX_URL=http://pg-ext-s3-gateway.pg-ext-s3-gateway.svc.cluster.local/pgrag-data/bge_small_en_v15.onnx \
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release --features remote_onnx && \
    echo "trusted = true" >> /usr/local/pgsql/share/extension/rag_bge_small_en_v15.control

RUN \
    cd exts/rag_jina_reranker_v1_tiny_en && \
    sed -i 's/pgrx = "0.14.1"/pgrx = { version = "0.14.1", features = [ "unsafe-postgres" ] }/g' Cargo.toml && \
    ORT_LIB_LOCATION=/ext-src/onnxruntime-src/build/Linux \
        REMOTE_ONNX_URL=http://pg-ext-s3-gateway.pg-ext-s3-gateway.svc.cluster.local/pgrag-data/jina_reranker_v1_tiny_en.onnx \
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release --features remote_onnx && \
    echo "trusted = true" >> /usr/local/pgsql/share/extension/rag_jina_reranker_v1_tiny_en.control

#########################################################################################
#
# Layer "pgvectorscale-build"
# Compile the pgvectorscale extension (Timescale). pgrx 0.16.1, distinct from
# neon's 0.12.9/0.14.1, so it installs its own cargo-pgrx. Build-time needs only
# PG core headers (pgrx init -> bindgen, libclang present in build-deps); the
# `requires = vector` in its control file is a runtime dep satisfied by
# pgvector-build in the final image. --no-default-features is mandatory: the
# crate's default pulls pg18, which conflicts with the target pgNN feature.
#
#########################################################################################
FROM pg-build-with-cargo AS pgvectorscale-build
ARG PG_VERSION
RUN \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo install --locked --version 0.16.1 cargo-pgrx && \
    /bin/bash -c 'cargo pgrx init --pg${PG_VERSION:1}=/usr/local/pgsql/bin/pg_config'

USER root
WORKDIR /ext-src
# pgvectorscale source tarball pulled via artget (lakebase-neon-*.yml artget step)
# into 3rd/. The tarball's top-level dir is the versioned name
# (pgvectorscale-huawei-cbu-aidatalake-26.8.1), which --strip-components=1 drops;
# the repo root then provides the pgvectorscale/ crate (Cargo.toml), same layout
# as the previous codehub checkout. No sha256 check: package comes from the
# internal artifact repo and the yml list pins the exact version.
COPY 3rd/pgvectorscale-huawei-cbu-aidatalake-26.8.1.tar.gz ./
RUN mkdir pgvectorscale-src && \
    tar xzf pgvectorscale-huawei-cbu-aidatalake-26.8.1.tar.gz --strip-components=1 -C pgvectorscale-src && \
    test -d pgvectorscale-src/pgvectorscale && \
    test -f pgvectorscale-src/pgvectorscale/Cargo.toml
ENV CARGO_TARGET_DIR=/opt/pgrx-target-0.16
RUN \
    cd pgvectorscale-src/pgvectorscale && \
    sed -i 's/pgrx = "=0.16.1"/pgrx = { version = "=0.16.1", features = ["unsafe-postgres"] }/g' Cargo.toml && \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release --no-default-features --features "pg${PG_VERSION#v} neon" && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/vectorscale.control


#########################################################################################
#
# Layer "pg_jsonschema-build"
# Compile "pg_jsonschema" extension
#
#########################################################################################

FROM build-deps AS pg_jsonschema-src
ARG PG_VERSION
# last release v0.3.3 - Oct 16, 2024
WORKDIR /ext-src
COPY code/pg_jsonschema ./pg_jsonschema-src

FROM rust-extensions-build-pgrx12 AS pg_jsonschema-build
COPY --from=pg_jsonschema-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_jsonschema-src
ENV CARGO_TARGET_DIR=/opt/pgrx-target-0.12
RUN \
    \
    # see commit 252b3685a27a0f4c31a0f91e983c6314838e89e8
    # `unsafe-postgres` feature allows to build pgx extensions
    # against postgres forks that decided to change their ABI name (like us).
    # With that we can build extensions without forking them and using stock
    # pgx. As this feature is new few manual version bumps were required.
    sed -i 's/pgrx = "0.12.6"/pgrx = { version = "0.12.9", features = [ "unsafe-postgres" ] }/g' Cargo.toml && \
    sed -i 's/pgrx-tests = "0.12.6"/pgrx-tests = "0.12.9"/g' Cargo.toml && \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release && \
    echo "trusted = true" >> /usr/local/pgsql/share/extension/pg_jsonschema.control

#########################################################################################
#
# Layer "pg_graphql-build"
# Compile "pg_graphql" extension
#
#########################################################################################

FROM build-deps AS pg_graphql-src
ARG PG_VERSION

# last release v1.5.9 - Oct 16, 2024
WORKDIR /ext-src
COPY compute/patches/pg_graphql.patch .
COPY code/pg_graphql ./pg_graphql-src
RUN cd pg_graphql-src && \
    sed -i 's/pgrx = "=0.12.6"/pgrx = { version = "0.12.9", features = [ "unsafe-postgres" ] }/g' Cargo.toml && \
    sed -i 's/pgrx-tests = "=0.12.6"/pgrx-tests = "=0.12.9"/g' Cargo.toml && \
    patch -p1 < /ext-src/pg_graphql.patch


FROM rust-extensions-build-pgrx12 AS pg_graphql-build
COPY --from=pg_graphql-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_graphql-src
ENV CARGO_TARGET_DIR=/opt/pgrx-target-0.12
RUN \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release && \
    # it's needed to enable extension because it uses untrusted C language
    sed -i 's/superuser = false/superuser = true/g' /usr/local/pgsql/share/extension/pg_graphql.control && \
    echo "trusted = true" >> /usr/local/pgsql/share/extension/pg_graphql.control

#########################################################################################
#
# Layer "pg_tiktoken-build"
# Compile "pg_tiktoken" extension
#
#########################################################################################

FROM build-deps AS pg_tiktoken-src
ARG PG_VERSION

# doesn't use releases
# 9118dd4549b7d8c0bbc98e04322499f7bf2fa6f7 - on Oct 29, 2024
WORKDIR /ext-src
COPY code/pg_tiktoken ./pg_tiktoken-src
# tiktoken-rs source tarball pulled via artget (lakebase-neon-*.yml artget step)
# into 3rd/. The tarball's top-level dir is the versioned name
# (tiktoken-rs-main), which --strip-components=1 drops; the repo root then
# provides the tiktoken-rs/ crate (Cargo.toml), same layout as the previous
# codehub checkout. No sha256 check: package comes from the internal artifact
# repo and the yml list pins the exact version.
COPY 3rd/tiktoken-rs-main.tar.gz ./
RUN mkdir tiktoken-rs-src && \
    tar xzf tiktoken-rs-main.tar.gz --strip-components=1 -C tiktoken-rs-src && \
    test -d tiktoken-rs-src/tiktoken-rs && \
    test -f tiktoken-rs-src/tiktoken-rs/Cargo.toml
# Pre-populate openai/tiktoken (tiktoken-rs's git submodule) so builds don't
# try to `git submodule update --init` from GitHub (unreachable in CI).
# tag: 0.13.0 (company open source mirror of github.com/openai/tiktoken)
COPY code/openai-tiktoken ./openai-tiktoken-src
RUN cd pg_tiktoken-src && \
    sed -i 's/pgrx = { version = "=0.12.6",/pgrx = { version = "0.12.9",/g' Cargo.toml && \
    sed -i 's/pgrx-tests = "=0.12.6"/pgrx-tests = "0.12.9"/g' Cargo.toml && \
    sed -i 's|tiktoken-rs = { git = "https://github.com/kelvich/tiktoken-rs" }|tiktoken-rs = { path = "/ext-src/tiktoken-rs-src/tiktoken-rs" }|g' Cargo.toml

FROM rust-extensions-build-pgrx12 AS pg_tiktoken-build
COPY --from=pg_tiktoken-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_tiktoken-src
ENV CARGO_TARGET_DIR=/opt/pgrx-target-0.12
# Redirect tiktoken-rs's `openai/tiktoken` git submodule URL to the pre-populated
# local copy (see pg_tiktoken-src stage) so any git operation never hits GitHub.
RUN git config --global url."file:///ext-src/openai-tiktoken-src".insteadOf "https://github.com/openai/tiktoken.git"
RUN \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release && \
    echo "trusted = true" >> /usr/local/pgsql/share/extension/pg_tiktoken.control

#################################################################################### #####
#
# Layer "pgx_ulid-build"
# Compile "pgx_ulid" extension for v16 and below
#
#########################################################################################

FROM build-deps AS pgx_ulid-src
ARG PG_VERSION

WORKDIR /ext-src
RUN case "${PG_VERSION:?}" in \
    "v14" | "v15" | "v16") \
        ;; \
    *) \
        echo "skipping the version of pgx_ulid for $PG_VERSION" && exit 0 \
        ;; \
    esac && \
    wget https://github.com/pksunkara/pgx_ulid/archive/refs/tags/v0.1.5.tar.gz -O pgx_ulid.tar.gz && \
    echo "9d1659a2da65af0133d5451c454de31b37364e3502087dadf579f790bc8bef17  pgx_ulid.tar.gz" | sha256sum --check && \
    mkdir pgx_ulid-src && cd pgx_ulid-src && tar xzf ../pgx_ulid.tar.gz --strip-components=1 -C . && \
    sed -i 's/pgrx       = "^0.11.2"/pgrx = { version = "=0.11.3", features = [ "unsafe-postgres" ] }/g' Cargo.toml

FROM rust-extensions-build AS pgx_ulid-build
COPY --from=pgx_ulid-src /ext-src/ /ext-src/
WORKDIR /ext-src/
ENV CARGO_TARGET_DIR=/opt/pgrx-target-0.11
RUN \
    if [ -d pgx_ulid-src ]; then \
        cd pgx_ulid-src && \
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release && \
        echo 'trusted = true' >> /usr/local/pgsql/share/extension/ulid.control; \
    fi

#########################################################################################
#
# Layer "pgx_ulid-pgrx12-build"
# Compile "pgx_ulid" extension for v17 and up
#
#########################################################################################

FROM build-deps AS pgx_ulid-pgrx12-src
ARG PG_VERSION

WORKDIR /ext-src
COPY code/pgx_ulid pgx_ulid-src
RUN case "${PG_VERSION:?}" in \
    "v17") \
        ;; \
    *) \
        echo "skipping the version of pgx_ulid for $PG_VERSION" && exit 0 \
        ;; \
    esac && \
    cd pgx_ulid-src && \
    sed -i 's/pgrx       = "^0.12.7"/pgrx       = { version = "0.12.9", features = [ "unsafe-postgres" ] }/g' Cargo.toml

FROM rust-extensions-build-pgrx12 AS pgx_ulid-pgrx12-build
ARG PG_VERSION
WORKDIR /ext-src
COPY --from=pgx_ulid-pgrx12-src /ext-src/ /ext-src/
ENV CARGO_TARGET_DIR=/opt/pgrx-target-0.12
RUN \
    if [ -d pgx_ulid-src ]; then \
        cd pgx_ulid-src && \
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release && \
        echo 'trusted = true' >> /usr/local/pgsql/share/extension/pgx_ulid.control; \
    fi

#########################################################################################
#
# Layer "pg_session_jwt-build"
# Compile "pg_session_jwt" extension
#
#########################################################################################

FROM build-deps AS pg_session_jwt-src
ARG PG_VERSION

# NOTE: local_proxy depends on the version of pg_session_jwt
# Do not update without approve from proxy team
# Make sure the version is reflected in proxy/src/serverless/local_conn_pool.rs
WORKDIR /ext-src
COPY code/pg_session_jwt pg_session_jwt-src
RUN cd pg_session_jwt-src && \
    sed -i 's/pgrx = "0.12.6"/pgrx = { version = "0.12.9", features = [ "unsafe-postgres" ] }/g' Cargo.toml && \
    sed -i 's/version = "0.12.6"/version = "0.12.9"/g' pgrx-tests/Cargo.toml && \
    sed -i 's/pgrx = "=0.12.6"/pgrx = { version = "=0.12.9", features = [ "unsafe-postgres" ] }/g' pgrx-tests/Cargo.toml && \
    sed -i 's/pgrx-macros = "=0.12.6"/pgrx-macros = "=0.12.9"/g' pgrx-tests/Cargo.toml && \
    sed -i 's/pgrx-pg-config = "=0.12.6"/pgrx-pg-config = "=0.12.9"/g' pgrx-tests/Cargo.toml

FROM rust-extensions-build-pgrx12 AS pg_session_jwt-build
COPY --from=pg_session_jwt-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_session_jwt-src
ENV CARGO_TARGET_DIR=/opt/pgrx-target-0.12
RUN \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo pgrx install --release

#########################################################################################
#
# Layer "pg-anon-pg-build"
# compile anon extension
#
#########################################################################################
FROM pg-build AS pg_anon-src
ARG PG_VERSION
COPY --from=pg-build /usr/local/pgsql/ /usr/local/pgsql/
WORKDIR /ext-src
COPY compute/patches/anon_v2.patch .
COPY code/postgresql_anonymizer pg_anon-src

# This is an experimental extension, never got to real production.
# !Do not remove! It can be present in shared_preload_libraries and compute will fail to start if library is not found.
ENV PATH="/usr/local/pgsql/bin/:$PATH"
RUN cd pg_anon-src && \
    find /usr/local/pgsql -type f | sed 's|^/usr/local/pgsql/||' > /before.txt && \
    sed -i 's/pgrx = "0.14.1"/pgrx = { version = "=0.14.1", features = [ "unsafe-postgres" ] }/g' Cargo.toml && \
    patch -p1 < /ext-src/anon_v2.patch

FROM rust-extensions-build-pgrx14 AS pg-anon-pg-build
ARG PG_VERSION
COPY --from=pg_anon-src /ext-src/ /ext-src/
WORKDIR /ext-src
RUN cd pg_anon-src && \
    make -j ${BUILD_JOBS} extension PG_CONFIG=/usr/local/pgsql/bin/pg_config PGVER=pg$(echo "$PG_VERSION" | sed 's/^v//') && \
    make -j ${BUILD_JOBS} install PG_CONFIG=/usr/local/pgsql/bin/pg_config PGVER=pg$(echo "$PG_VERSION" | sed 's/^v//') && \
    chmod -R a+r ../pg_anon-src && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/anon.control;

########################################################################################

#########################################################################################
#
# Layer "wal2json-build"
# Compile "wal2json" extension
#
#########################################################################################

FROM build-deps AS wal2json-src
ARG PG_VERSION

# wal2json wal2json_2_6 supports v17
# last release wal2json_2_6 - Apr 25, 2024
WORKDIR /ext-src
COPY code/wal2json wal2json-src

FROM pg-build AS wal2json-build
COPY --from=wal2json-src /ext-src/ /ext-src/
WORKDIR /ext-src/wal2json-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install

#########################################################################################
#
# Layer "pg_ivm"
# compile pg_ivm extension
#
#########################################################################################
FROM build-deps AS pg_ivm-src
ARG PG_VERSION

# pg_ivm v1.9 supports v17
# last release v1.9 - Jul 31
WORKDIR /ext-src
COPY code/pg_ivm pg_ivm-src

FROM pg-build AS pg_ivm-build
COPY --from=pg_ivm-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_ivm-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pg_ivm.control

#########################################################################################
#
# Layer "pg_partman"
# compile pg_partman extension
#
#########################################################################################
FROM build-deps AS pg_partman-src
ARG PG_VERSION

# should support v17 https://github.com/pgpartman/pg_partman/discussions/693
# last release 5.1.0  Apr 2, 2024
WORKDIR /ext-src
COPY code/pg_partman pg_partman-src

FROM pg-build AS pg_partman-build
COPY --from=pg_partman-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_partman-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pg_partman.control

#########################################################################################
#
# Layer "pg_mooncake"
# compile pg_mooncake extension
#
#########################################################################################
FROM build-deps AS pg_mooncake-src
ARG PG_VERSION
WORKDIR /ext-src
COPY compute/patches/duckdb_v113.patch .
RUN wget --no-check-certificate https://cmc.cloudartifact.szv.dragon.tools.huawei.com/artifactory/opensource_general/pg_mooncake/v0.1.2/package/pg_mooncake-0.1.2.tar.gz -O pg_mooncake.tar.gz && \
    echo "4550473784fcdd2e1e18062bc01eb9c286abd27cdf5e11a4399be6c0a426ba90 pg_mooncake.tar.gz" | sha256sum --check && \
    mkdir pg_mooncake-src && cd pg_mooncake-src && tar xzf ../pg_mooncake.tar.gz --strip-components=1 -C . && \
    cd third_party/duckdb && patch -p1 < /ext-src/duckdb_v113.patch && cd ../.. && \
    echo "make -f pg_mooncake-src/Makefile.build installcheck TEST_DIR=./test SQL_DIR=./sql SRC_DIR=./src" > neon-test.sh && \
    chmod a+x neon-test.sh

FROM rust-extensions-build AS pg_mooncake-build
COPY --from=pg_mooncake-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_mooncake-src
RUN echo "[pg_mooncake] BUILD_JOBS=${BUILD_JOBS:-2} CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}" && \
    make release -j ${BUILD_JOBS:-2} && \
    make install -j ${BUILD_JOBS:-2} && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pg_mooncake.control

#########################################################################################
#
# Layer "pg-duckdb-pg-build"
# compile pg_duckdb extension
#
#########################################################################################
FROM build-deps AS pg_duckdb-src
WORKDIR /ext-src
COPY compute/patches/pg_duckdb_v031.patch .
COPY compute/patches/duckdb_v120.patch .
# pg_duckdb from codehub mirror; duckdb source tarball pulled directly from the
# internal artifact repo (opensource_general/duckdb/1.2.0) — no artget step, no
# GitHub access needed. pg_duckdb's checkout already carries a
# third_party/duckdb/ placeholder dir, so unpack straight into it.
COPY code/pg_duckdb ./pg_duckdb-src
RUN wget --no-check-certificate https://cmc.cloudartifact.szv.dragon.tools.huawei.com/artifactory/opensource_general/duckdb/1.2.0/package/duckdb-1.2.0.tar.gz -O duckdb-1.2.0.tar.gz && \
    tar xzf duckdb-1.2.0.tar.gz --strip-components=1 -C pg_duckdb-src/third_party/duckdb && \
    test -f pg_duckdb-src/third_party/duckdb/src/CMakeLists.txt && \
    cd pg_duckdb-src && \
    patch -p1 < /ext-src/pg_duckdb_v031.patch && \
    cd third_party/duckdb && \
    patch -p1 < /ext-src/duckdb_v120.patch && \
    cd ../.. && \
    # pg_duckdb's Makefile runs `git submodule update --init --recursive` and
    # fails on the missing `.git/modules/third_party/duckdb/HEAD` marker (GitHub/
    # SSL unreachable in CI). duckdb sources are already pre-populated by the tar
    # unpack above, so fabricate the marker to make `make install` skip the fetch.
    mkdir -p .git/modules/third_party/duckdb && \
    echo "5f5512b827df6397afd31daedb4bbdee76520019" > .git/modules/third_party/duckdb/HEAD && \
    git config --global http.sslVerify false

FROM pg-build AS pg_duckdb-build
ARG PG_VERSION
COPY --from=pg_duckdb-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_duckdb-src
# Belt-and-suspenders: make sure `make install` never reaches out to the network
# for the duckdb submodule (marker already fabricated in pg_duckdb-src).
RUN git config --global http.sslVerify false && \
    mkdir -p .git/modules/third_party/duckdb && \
    echo "5f5512b827df6397afd31daedb4bbdee76520019" > .git/modules/third_party/duckdb/HEAD && \
    make install -j ${BUILD_JOBS} && \
    echo 'trusted = true' >> /usr/local/pgsql/share/extension/pg_duckdb.control

#########################################################################################
#
# Layer "pg_repack"
# compile pg_repack extension
#
#########################################################################################

FROM build-deps AS pg_repack-src
ARG PG_VERSION
WORKDIR /ext-src
COPY code/pg_repack pg_repack-src

FROM rust-extensions-build AS pg_repack-build
COPY --from=pg_repack-src /ext-src/ /ext-src/
WORKDIR /ext-src/pg_repack-src
RUN make -j ${BUILD_JOBS} && \
    make -j ${BUILD_JOBS} install


#########################################################################################
#
# Layer "pgaudit"
# compile pgaudit extension
#
#########################################################################################

FROM build-deps AS pgaudit-src
ARG PG_VERSION
WORKDIR /ext-src
COPY "compute/patches/pgaudit-parallel_workers-${PG_VERSION}.patch" .
COPY code/pgaudit pgaudit-src
RUN case "${PG_VERSION}" in \
    "v14") \
    export PGAUDIT_VERSION=1.6.3 \
    export PGAUDIT_CHECKSUM=37a8f5a7cc8d9188e536d15cf0fdc457fcdab2547caedb54442c37f124110919 \
    ;; \
    "v15") \
    export PGAUDIT_VERSION=1.7.1 \
    export PGAUDIT_CHECKSUM=e9c8e6e092d82b2f901d72555ce0fe7780552f35f8985573796cd7e64b09d4ec \
    ;; \
    "v16") \
    export PGAUDIT_VERSION=16.1 \
    export PGAUDIT_CHECKSUM=3bae908ab70ba0c6f51224009dbcfff1a97bd6104c6273297a64292e1b921fee \
    ;; \
    "v17") \
    export PGAUDIT_VERSION=17.1 \
    export PGAUDIT_CHECKSUM=9c5f37504d393486cc75d2ced83f75f5899be64fa85f689d6babb833b4361e6c \
    ;; \
    *) \
    echo "pgaudit is not supported on this PostgreSQL version" && exit 1;; \
    esac && \
    cd pgaudit-src && \
    patch -p1 < "/ext-src/pgaudit-parallel_workers-${PG_VERSION}.patch"

FROM pg-build AS pgaudit-build
COPY --from=pgaudit-src /ext-src/ /ext-src/
WORKDIR /ext-src/pgaudit-src
RUN make install USE_PGXS=1 -j ${BUILD_JOBS}

#########################################################################################
#
# Layer "pgauditlogtofile"
# compile pgauditlogtofile extension
#
#########################################################################################

FROM build-deps AS pgauditlogtofile-src
ARG PG_VERSION
WORKDIR /ext-src
COPY code/pgauditlogtofile pgauditlogtofile-src
RUN case "${PG_VERSION}" in \
    "v14" | "v15" | "v16" | "v17") \
    export PGAUDITLOGTOFILE_VERSION=v1.6.4 \
    export PGAUDITLOGTOFILE_CHECKSUM=ef801eb09c26aaa935c0dabd92c81eb9ebe338930daa9674d420a280c6bc2d70 \
    ;; \
    *) \
    echo "pgauditlogtofile is not supported on this PostgreSQL version" && exit 1;; \
    esac

FROM pg-build AS pgauditlogtofile-build
COPY --from=pgauditlogtofile-src /ext-src/ /ext-src/
WORKDIR /ext-src/pgauditlogtofile-src
RUN make install USE_PGXS=1 -j ${BUILD_JOBS}

#########################################################################################
#
# Layer "neon-ext-build"
# compile neon extensions
#
#########################################################################################
FROM pg-build-with-cargo AS neon-ext-build
ARG PG_VERSION

USER root
COPY . .

COPY /code /opt/neon-git-deps/
RUN git config --global url."file:///opt/neon-git-deps/rust-postgres".insteadOf "https://github.com/neondatabase/rust-postgres.git" && \
    git config --global url."file:///opt/neon-git-deps/azure-sdk-for-rust".insteadOf "https://github.com/neondatabase/azure-sdk-for-rust.git" && \
    git config --global url."file:///opt/neon-git-deps/tokio-epoll-uring".insteadOf "https://github.com/neondatabase/tokio-epoll-uring.git" && \
    git config --global url."file:///opt/neon-git-deps/framed-websockets".insteadOf "https://github.com/neondatabase/framed-websockets"
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

# Re-apply cargo mirror config (overwritten by COPY above) and set up git insteadOf
RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml

RUN make -j ${BUILD_JOBS} -C pgxn -s install-compute \
      BUILD_TYPE=release CARGO_BUILD_FLAGS="--release" NEON_CARGO_ARTIFACT_TARGET_DIR="$(pwd)/target/release"

#########################################################################################
#
# Layer "extensions-none"
#
#########################################################################################
FROM build-deps AS extensions-none

RUN mkdir /usr/local/pgsql

#########################################################################################
#
# Layer "extensions-minimal"
#
# This subset of extensions includes the extensions that we have in
# shared_preload_libraries by default.
#
#########################################################################################
FROM build-deps AS extensions-minimal

COPY --from=pgrag-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=timescaledb-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_cron-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_partman-build /usr/local/pgsql/ /usr/local/pgsql/

#########################################################################################
#
# Layer "extensions-all"
# Bundle together all the extensions
#
#########################################################################################
FROM build-deps AS extensions-all

# Public extensions
COPY --from=postgis-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgrouting-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=plv8-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=h3-pg-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=h3-pg-build /h3/usr /
COPY --from=postgresql-unit-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgvector-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_textsearch-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgvectorscale-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgjwt-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgrag-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_jsonschema-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_graphql-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_tiktoken-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=hypopg-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=online_advisor-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_hashids-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=rum-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgtap-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=ip4r-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=prefix-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=hll-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=plpgsql_check-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=timescaledb-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_hint_plan-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_cron-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgx_ulid-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgx_ulid-pgrx12-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_session_jwt-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=rdkit-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_uuidv7-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_roaringbitmap-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_semver-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=wal2json-build /usr/local/pgsql /usr/local/pgsql
COPY --from=pg-anon-pg-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_ivm-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_partman-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_mooncake-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_duckdb-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pg_repack-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgaudit-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=pgauditlogtofile-build /usr/local/pgsql/ /usr/local/pgsql/

#########################################################################################
#
# Layer "neon-pg-ext-build"
# Includes Postgres and all the extensions chosen by EXTENSIONS arg.
#
#########################################################################################
FROM extensions-${EXTENSIONS} AS neon-pg-ext-build

#########################################################################################
#
# Compile the Neon-specific `compute_ctl`, `fast_import`, and `local_proxy` binaries
#
#########################################################################################
FROM build-deps-with-cargo AS compute-tools
ARG BUILD_TAG
ARG CARGO_JOBS=4
ENV BUILD_TAG=$BUILD_TAG
ENV CARGO_BUILD_JOBS=${CARGO_JOBS:-4}

USER nonroot
# Copy entire project to get Cargo.* files with proper dependencies for the whole project
COPY --chown=nonroot . .
# Fix shallow clone issues and create branch references for cargo git dependencies
COPY --chown=nonroot /code /opt/neon-git-deps/
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true

RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml && \
    git config --global url."file:///opt/neon-git-deps/rust-postgres".insteadOf "https://github.com/neondatabase/rust-postgres.git" && \
    git config --global url."file:///opt/neon-git-deps/azure-sdk-for-rust".insteadOf "https://github.com/neondatabase/azure-sdk-for-rust.git" && \
    git config --global url."file:///opt/neon-git-deps/tokio-epoll-uring".insteadOf "https://github.com/neondatabase/tokio-epoll-uring.git" && \
    git config --global url."file:///opt/neon-git-deps/framed-websockets".insteadOf "https://github.com/neondatabase/framed-websockets" && \
    echo "[compute-tools] CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}" && \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" RUST_BACKTRACE=full cargo build --profile release-line-debug-size-lto --bin compute_ctl --bin fast_import --bin local_proxy && \
    mkdir target-bin && \
    cp target/release-line-debug-size-lto/compute_ctl \
       target/release-line-debug-size-lto/fast_import \
       target/release-line-debug-size-lto/local_proxy \
       target-bin

#########################################################################################
#
# Layer "pgbouncer"
#
#########################################################################################

FROM ${HCE_BASE_IMAGE} AS pgbouncer

ARG BUILD_JOBS=8
ARG CARGO_JOBS=4
ENV BUILD_JOBS=${BUILD_JOBS:-8}
ENV CARGO_BUILD_JOBS=${CARGO_JOBS:-4}

ENV RUSTUP_UPDATE_ROOT=http://rust.inhuawei.com/rustup-static/rustup
ENV RUSTUP_DIST_SERVER=http://rust.inhuawei.com/rustup-static
RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml

COPY .build_config/lakebase-neon/hce.repo /etc/yum.repos.d/hce.repo

RUN --mount=type=cache,target=/var/cache/yum \
    set -e \
    && yum makecache \
    && yum install -y --allowerasing --nobest \
        gcc gcc-c++ make \
        git \
        ca-certificates \
        autoconf \
        automake \
        libevent-devel \
        libtool \
        pkgconfig \
        libcurl-devel \
        openssl-devel \
    && true

# Use `dist_man_MANS=` to skip manpage generation (which requires python3/pandoc)
ENV PGBOUNCER_TAG=pgbouncer_1_26_1
COPY code/pgbouncer pgbouncer
RUN set -e \
    && cd pgbouncer \
    && ./autogen.sh \
    && ./configure --prefix=/usr/local/pgbouncer \
    && make -j ${BUILD_JOBS} dist_man_MANS= \
    && make install dist_man_MANS=

#########################################################################################
#
# Layer "exporters"
#
#########################################################################################
FROM build-deps AS exporters
ARG TARGETARCH=amd64
# Keep sql_exporter version same as in build-tools/Dockerfile and
# test_runner/regress/test_compute_metrics.py
# See comment on the top of the file regading `echo`, `-e` and `\n`
RUN if [ "$TARGETARCH" = "amd64" ]; then\
        postgres_exporter_sha256='59aa4a7bb0f7d361f5e05732f5ed8c03cc08f78449cef5856eadec33a627694b';\
        pgbouncer_exporter_sha256='c9f7cf8dcff44f0472057e9bf52613d93f3ffbc381ad7547a959daa63c5e84ac';\
        sql_exporter_sha256='9a41127a493e8bfebfe692bf78c7ed2872a58a3f961ee534d1b0da9ae584aaab';\
    else\
        postgres_exporter_sha256='d1dedea97f56c6d965837bfd1fbb3e35a3b4a4556f8cccee8bd513d8ee086124';\
        pgbouncer_exporter_sha256='217c4afd7e6492ae904055bc14fe603552cf9bac458c063407e991d68c519da3';\
        sql_exporter_sha256='530e6afc77c043497ed965532c4c9dfa873bc2a4f0b3047fad367715c0081d6a';\
    fi\
    && curl -sLk https://cmc.cloudartifact.szv.dragon.tools.huawei.com/artifactory/opensource_general/postgres_exporter/v0.17.1/package/postgres_exporter-0.17.1.linux-${TARGETARCH}.tar.gz\
     | tar xzf - --strip-components=1 -C.\
    && curl -sLk https://cmc.cloudartifact.szv.dragon.tools.huawei.com/artifactory/opensource_general/pgbouncer_exporter/v0.10.2/package/pgbouncer_exporter-0.10.2.linux-${TARGETARCH}.tar.gz\
     | tar xzf - --strip-components=1 -C.\
    && curl -sLk https://cmc.cloudartifact.szv.dragon.tools.huawei.com/artifactory/opensource_general/sql_exporter/0.17.3/package/sql_exporter-0.17.3.linux-${TARGETARCH}.tar.gz\
     | tar xzf - --strip-components=1 -C.\
    && echo "${postgres_exporter_sha256} postgres_exporter" | sha256sum -c -\
    && echo "${pgbouncer_exporter_sha256} pgbouncer_exporter" | sha256sum -c -\
    && echo "${sql_exporter_sha256} sql_exporter" | sha256sum -c -

#########################################################################################
#
# Clean up postgres folder before inclusion
#
#########################################################################################
FROM neon-ext-build AS postgres-cleanup-layer

COPY --from=neon-pg-ext-build /usr/local/pgsql /usr/local/pgsql

# Remove binaries from /bin/ that we won't use (or would manually copy & install otherwise)
RUN cd /usr/local/pgsql/bin && rm -f ecpg raster2pgsql shp2pgsql pgtopo_export pgtopo_import pgsql2shp

# Remove headers that we won't need anymore - we've completed installation of all extensions
RUN rm -r /usr/local/pgsql/include

# Remove static postgresql libraries - all compilation is finished, so we
# can now remove these files - they must be included in other binaries by now
# if they were to be used by other libraries.
RUN rm /usr/local/pgsql/lib/lib*.a

#########################################################################################
#
# Preprocess the sql_exporter configuration files
#
#########################################################################################
FROM build-deps AS sql_exporter_preprocessor
ARG PG_VERSION

USER nonroot
WORKDIR /home/nonroot

COPY --chown=nonroot compute compute

RUN make PG_VERSION="${PG_VERSION:?}" -C compute

#########################################################################################
#
# Layer extension-tests
#
#########################################################################################

FROM pg-build AS extension-tests
ARG PG_VERSION=v17
ARG DEBIAN_VERSION=bookworm

# This is required for the PostGIS test. proj-devel from openEuler repos;
# gdal-devel dropped (HCE/openEuler lack it; postgis built --without-raster so
# raster tests are off and gdal is not needed).
RUN --mount=type=cache,target=/var/cache/yum \
    yum makecache --enablerepo=oe-everything --enablerepo=oe-epol \
    && yum install -y --allowerasing --nobest --enablerepo=oe-everything --enablerepo=oe-epol proj-devel time \
    && true

COPY docker-compose/ext-src/ /ext-src/

COPY --from=pg-build /postgres /postgres
COPY --from=postgis-build /usr/local/pgsql/ /usr/local/pgsql/
COPY --from=postgis-build /ext-src/postgis-src /ext-src/postgis-src
COPY --from=plv8-src /ext-src/ /ext-src/
COPY --from=h3-pg-src /ext-src/h3-pg-src /ext-src/h3-pg-src
COPY --from=postgresql-unit-src /ext-src/ /ext-src/
COPY --from=pgvector-src /ext-src/ /ext-src/
COPY --from=pgjwt-src /ext-src/ /ext-src/
#COPY --from=pgrag-src /ext-src/ /ext-src/
#COPY --from=pg_jsonschema-src /ext-src/ /ext-src/
COPY --from=pg_graphql-src /ext-src/ /ext-src/
#COPY --from=pg_tiktoken-src /ext-src/ /ext-src/
COPY --from=hypopg-src /ext-src/ /ext-src/
COPY --from=online_advisor-src /ext-src/ /ext-src/
COPY --from=pg_hashids-src /ext-src/ /ext-src/
COPY --from=rum-src /ext-src/ /ext-src/
COPY --from=pgtap-src /ext-src/ /ext-src/
COPY --from=ip4r-src /ext-src/ /ext-src/
COPY --from=prefix-src /ext-src/ /ext-src/
COPY --from=hll-src /ext-src/ /ext-src/
COPY --from=plpgsql_check-src /ext-src/ /ext-src/
#COPY --from=timescaledb-src /ext-src/ /ext-src/
COPY --from=pg_hint_plan-src /ext-src/ /ext-src/
# pg_hint_plan patches only exist for v16/v17; skip patch for v14/v15
RUN cd /ext-src/pg_hint_plan-src && \
    if [ -f /ext-src/pg_hint_plan_${PG_VERSION:?}.patch ]; then \
      patch -p1 < /ext-src/pg_hint_plan_${PG_VERSION:?}.patch; \
    else \
      echo "no pg_hint_plan patch for ${PG_VERSION}, skipping"; \
    fi
COPY --from=pg_cron-src /ext-src/ /ext-src/
#COPY --from=pgx_ulid-src /ext-src/ /ext-src/
#COPY --from=pgx_ulid-pgrx12-src /ext-src/ /ext-src/
#COPY --from=pg_session_jwt-src /ext-src/ /ext-src/
#COPY --from=rdkit-src /ext-src/ /ext-src/
COPY --from=pg_uuidv7-src /ext-src/ /ext-src/
COPY --from=pg_roaringbitmap-src /ext-src/ /ext-src/
COPY --from=pg_semver-src /ext-src/ /ext-src/
#COPY --from=wal2json-src /ext-src/ /ext-src/
COPY --from=pg_ivm-src /ext-src/ /ext-src/
COPY --from=pg_partman-src /ext-src/ /ext-src/
#COPY --from=pg_mooncake-src /ext-src/ /ext-src/
COPY --from=pg_repack-src /ext-src/ /ext-src/
COPY --from=pg_repack-build /usr/local/pgsql/ /usr/local/pgsql/
COPY compute/patches/pg_repack.patch /ext-src
RUN cd /ext-src/pg_repack-src && patch -p1 </ext-src/pg_repack.patch && rm -f /ext-src/pg_repack.patch

COPY docker-compose/run-tests.sh /run-tests.sh
RUN chmod 755 /run-tests.sh
RUN echo /usr/local/pgsql/lib > /etc/ld.so.conf.d/00-neon.conf && /sbin/ldconfig
# TODO(euler): libtap-parser-sourcehandler-pgtap-perl is a Debian perl module name;
# on EulerOS it may need `cpan TAP::Parser::SourceHandler::pgTAP` or a different rpm.
# parallel/jq may need EPEL or different names on EulerOS 2.0SP9.
RUN --mount=type=cache,target=/var/cache/yum \
    yum makecache --enablerepo=oe-everything --enablerepo=oe-epol \
    && yum install -y --allowerasing --nobest --enablerepo=oe-everything --enablerepo=oe-epol jq \
    && (yum install -y --allowerasing --nobest --enablerepo=oe-everything --enablerepo=oe-epol parallel || echo "WARN: parallel not packaged; run-tests may run serially") \
    && rm -f /ext-src/*.tar.gz /ext-src/*.patch
ENV PATH=/usr/local/pgsql/bin:$PATH
ENV PGHOST=compute1
ENV PGPORT=55433
ENV PGUSER=cloud_admin
ENV PGDATABASE=postgres
ENV PG_VERSION=${PG_VERSION:?}

#########################################################################################
#
# Final layer
# Put it all together into the final image
#
#########################################################################################
FROM ${HCE_BASE_IMAGE}
ARG DEBIAN_VERSION=bookworm

ENV RUSTUP_UPDATE_ROOT=http://rust.inhuawei.com/rustup-static/rustup
ENV RUSTUP_DIST_SERVER=http://rust.inhuawei.com/rustup-static
RUN mkdir -p /home/nonroot/.cargo && \
    echo -e "[source.crates-io]\nreplace-with = 'mirror'\n\n[source.mirror]\nregistry = \"sparse+http://mirrors.tools.huawei.com/cargo/\"\n\n[net]\ngit-fetch-with-cli = true\n\n[http]\nssl-check = false" > /home/nonroot/.cargo/config.toml

# Use strict mode for bash to catch errors early
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

# Internal yum repo for the shipped runtime image; removed after install.
COPY .build_config/lakebase-neon/hce.repo /etc/yum.repos.d/hce.repo

# TODO(euler): verify EACH of these runtime package names in EulerOS 2.0SP9, in
# particular: boost-iostreams/regex/serialization/system subpackages (may need
# `boost` main instead), SFCGAL, libuuid (ossp-uuid extension needs the ossp
# variant which EulerOS may not package), libprotobuf-c, rsyslog-gnutls,
# procps-ng, locale data (glibc-langpack-en).
RUN yum makecache --enablerepo=oe-everything --enablerepo=oe-epol && \
    yum install -y --allowerasing --nobest --enablerepo=oe-everything --enablerepo=oe-epol \
        ca-certificates \
        gdb \
        iproute \
        boost-iostreams boost-regex boost-serialization boost-system \
        libcurl \
        libevent \
        geos \
        lz4 \
        libuuid \
        protobuf-c \
        readline \
        libxml2 \
        libxslt \
        libzstd \
        glibc-langpack-en glibc-common \
        lsof \
        procps-ng \
        rsyslog-gnutls \
        screen \
        tcpdump \
        libicu proj \
    && yum clean all \
    && rm -f /etc/yum.repos.d/hce.repo \
    && rm -rf /var/cache/yum /tmp/* /var/tmp/* \
    && (localedef -i en_US -c -f UTF-8 en_US.UTF-8 || true)

# Add user postgres
RUN mkdir -p /var/db && useradd -m -d /var/db/postgres postgres && \
    printf 'minlen=0\nminclass=0\nretry=1\ndictcheck=0\nenforce=0\n' > /etc/security/pwquality.conf && \
    { echo "postgres:test_console_pass" | chpasswd || true ; } && \
    mkdir /var/db/postgres/compute && mkdir /var/db/postgres/specs && \
    mkdir /var/db/postgres/pgbouncer && \
    chown -R postgres:postgres /var/db/postgres && \
    chmod 0750 /var/db/postgres/compute && \
    chmod 0750 /var/db/postgres/pgbouncer && \
    # create folder for file cache
    mkdir -p -m 777 /neon/cache && \
    # Create remote extension download directory
    mkdir /usr/local/download_extensions && \
    chown -R postgres:postgres /usr/local/download_extensions

# pgbouncer and its config
COPY --from=pgbouncer         /usr/local/pgbouncer/bin/pgbouncer /usr/local/bin/pgbouncer
COPY --chown=postgres compute/etc/pgbouncer.ini /etc/pgbouncer.ini
RUN chmod 0666 /etc/pgbouncer.ini

COPY --from=postgres-cleanup-layer --chown=postgres /usr/local/pgsql /usr/local
COPY --from=compute-tools --chown=postgres /home/nonroot/target-bin/compute_ctl /usr/local/bin/compute_ctl
COPY --from=compute-tools --chown=postgres /home/nonroot/target-bin/fast_import /usr/local/bin/fast_import

# local_proxy and its config
COPY --from=compute-tools --chown=postgres /home/nonroot/target-bin/local_proxy /usr/local/bin/local_proxy
RUN mkdir -p /etc/local_proxy && chown postgres:postgres /etc/local_proxy

# Metrics exporter binaries and configuration files
COPY --from=exporters ./postgres_exporter /bin/postgres_exporter
COPY --from=exporters ./pgbouncer_exporter /bin/pgbouncer_exporter
COPY --from=exporters ./sql_exporter /bin/sql_exporter

COPY --chown=postgres compute/etc/postgres_exporter.yml /etc/postgres_exporter.yml

COPY --from=sql_exporter_preprocessor /home/nonroot/compute/etc/sql_exporter.yml               /etc/sql_exporter.yml
COPY --from=sql_exporter_preprocessor /home/nonroot/compute/etc/neon_collector.yml             /etc/neon_collector.yml
COPY --from=sql_exporter_preprocessor /home/nonroot/compute/etc/sql_exporter_autoscaling.yml   /etc/sql_exporter_autoscaling.yml
COPY --from=sql_exporter_preprocessor /home/nonroot/compute/etc/neon_collector_autoscaling.yml /etc/neon_collector_autoscaling.yml
RUN chmod 0644 /etc/sql_exporter.yml /etc/neon_collector.yml /etc/sql_exporter_autoscaling.yml /etc/neon_collector_autoscaling.yml

# Make the libraries we built available
COPY compute/etc/ld.so.conf.d/00-neon.conf /etc/ld.so.conf.d/00-neon.conf
RUN chmod 0666 /etc/ld.so.conf.d/00-neon.conf
RUN /sbin/ldconfig

# rsyslog config permissions
# directory for rsyslogd pid file
RUN mkdir /var/run/rsyslogd && \
    chown -R postgres:postgres /var/run/rsyslogd && \
    chown -R postgres:postgres /etc/rsyslog.d/


ENV LANG=en_US.utf8
USER postgres
ENTRYPOINT ["/usr/local/bin/compute_ctl"]
