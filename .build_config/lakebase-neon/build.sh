#!/bin/bash
# Build one of the lakebase-neon Docker images (compute / storage / build_tool).
#
# Multi-arch + multi-PG-version build driver. The cloudbuild pipeline runs this
# on an x86 or aarch64 build host; the host arch decides which arch we build for
# (native build, no QEMU), exactly like the lakebase-admin dual-arch flow.
#
# Image tag (mirrors the previous behavior, plus an arch suffix):
#   - build_type == release        => ${VERSION}.${ARCH}
#   - otherwise (snapshot)          => ${VERSION}.${CID_BUILD_TIME}.${ARCH}
#   - compute adds the PG version to the image NAME: compute-node-${PG_VERSION}
#
# Env vars (all optional unless noted):
#   VERSION          base version number                       (required)
#   CID_BUILD_TIME   CI build timestamp                        (snapshot tags)
#   build_type       release => version-only tag; else version+timestamp
#   IMAGE_TYPE       compute | storage | build_tool            (default: compute)
#   PG_VERSION       v14 | v15 | v16 | v17 (and v18 later)     (default: v17,
#                                                              compute only)
#   ARCH             x86_64 | aarch64                          (default: uname -m)
#   BASE_IMAGE_SHA   base image digest (forwarded to the Dockerfile)
#   HCE_BASE_IMAGE   full HCE base image ref, arch-specific (build.sh auto-selects
#                    per ARCH; override only for testing)
#   BUILD_TOOLS_TAG  build-tools image tag                    (storage only;
#                                                              default: pinned)
#
# Opt-in build-speed enhancements (no effect when unset):
#   DOCKER_BUILDKIT   force BuildKit on/off (auto: compute=1, storage/build_tool=0)
#   CACHE_FROM        image ref for --cache-from (registry-backed build cache)
#   CACHE_TO          image ref for --cache-to   (exported with mode=max)
#   EXTRA_BUILD_ARGS  extra "--build-arg KEY=VAL" pairs, space-separated
#
# Usage (from repo root, like CI does):
#   sh .build_config/lakebase-neon/build.sh
#   IMAGE_TYPE=storage build_type=release VERSION=1.0.1 sh .build_config/lakebase-neon/build.sh
#   IMAGE_TYPE=compute PG_VERSION=v17 ARCH=aarch64 sh .build_config/lakebase-neon/build.sh
set -euo pipefail

WORKSPACE=$(
  cd "$(dirname "$0")/../.." || exit 1
  pwd
)
echo "[build] workspace=${WORKSPACE}"

# ---- arch normalization -----------------------------------------------------
# Build host arch (native build per arch, like lakebase-admin). uname -m gives
# x86_64 / aarch64 on the linux build hosts.
ARCH="${ARCH:-$(uname -m)}"
case "${ARCH}" in
  x86_64|amd64)   ARCH=x86_64;  GOARCH=amd64 ;;
  aarch64|arm64)  ARCH=aarch64; GOARCH=arm64  ;;
  *) echo "[build] ERROR: unsupported ARCH '${ARCH}'" >&2; exit 1 ;;
esac
echo "[build] arch=${ARCH} (goarch=${GOARCH})"

# ---- PG version (compute only; v14..v17 now, v18 when introduced) -----------
PG_VERSION="${PG_VERSION:-v17}"

# ---- build-tools tag (arch-specific default; override via BUILD_TOOLS_TAG) ----
# storage build uses build-tools as its base image (3 FROM stages). The tag must
# match the arch of the build host. When BUILD_TOOLS_TAG is not explicitly set,
# default to the latest known-good build-tools tag per arch (update after
# rebuilding build-tools).
case "${ARCH}" in
  x86_64)  BUILD_TOOLS_TAG="${BUILD_TOOLS_TAG:-1.0.0.SNAPSHOT.20261012170938.x86_64}" ;;
  aarch64) BUILD_TOOLS_TAG="${BUILD_TOOLS_TAG:-1.0.0.SNAPSHOT.20261012173238.aarch64}" ;;
esac

# ---- HCE base image (arch-specific full image ref) -------------------------
# x86 and ARM use different registry paths / naming conventions:
#   x86_64:  registry-cbu.huawei.com/hce_docker/hce_x86_64:2.0.2607.1
#   aarch64: registry-cbu.huawei.com/fuxi-build-env/30-scaffold/hce2:nobuildbox.52390909.aarch64
case "${ARCH}" in
  x86_64)
    HCE_BASE_IMAGE="${HCE_BASE_IMAGE:-registry-cbu.huawei.com/hce_docker/hce_x86_64:2.0.2607.1}" ;;
  aarch64)
    HCE_BASE_IMAGE="${HCE_BASE_IMAGE:-registry-cbu.huawei.com/fuxi-build-env/30-scaffold/hce2:nobuildbox.52390909.aarch64}" ;;
esac
echo "[build] HCE_BASE_IMAGE = ${HCE_BASE_IMAGE}"

# Local tags: after pre-pulling, images are retagged to these local names so
# BuildKit resolves them from the local store (no registry metadata lookup →
# no x509/SAN error on CN-only certs, a known BuildKit bug in Docker 18.09).
LOCAL_HCE_TAG="lakebase-hce:${ARCH}"
LOCAL_BT_TAG="lakebase-bt:${BUILD_TOOLS_TAG}"

# ---- image tag: release => version+arch; otherwise version+timestamp+arch ---
# Arch suffix ensures x86 and ARM images have distinct tags in the registry.
if [ "${BUILD_TYPE:-}" = "release" ]; then
  IMAGE_TAG="${VERSION}.${ARCH}"
else
  IMAGE_TAG="${VERSION}.${CID_BUILD_TIME}.${ARCH}"
fi

IMAGE_TYPE="${IMAGE_TYPE:-compute}"
# 业务镜像（compute-node / neon）推送组织名：由流水线参数 IMAGE_ORG 注入，
# 未配置（或为空）时回退到原组织 lakebase
IMAGE_ORG="${IMAGE_ORG:-lakebase}"
REGISTRY="registry-cbu.huawei.com/${IMAGE_ORG}/neondatabase"
# build-tools 镜像暂不迁移，仍固定使用旧组织 lakebase
BUILD_TOOLS_REGISTRY="registry-cbu.huawei.com/lakebase/neondatabase"

# ---- BuildKit vs legacy builder --------------------------------------------
# compute-node.Dockerfile uses --mount=type=cache for yum (9 directives) →
#   requires BuildKit. HCE resolves locally after pre-pull on x86; ARM needs
#   the local-tag retag workaround (BuildKit TLS resolver ignores insecure-regs).
# storage / build_tool Dockerfiles have no --mount directives → use legacy
#   builder (DOCKER_BUILDKIT=0), which respects Docker daemon's
#   insecure-registries config → no x509/SAN issue with CN-only certs.
case "${IMAGE_TYPE}" in
  compute) export DOCKER_BUILDKIT="${DOCKER_BUILDKIT:-1}" ;;
  *)       export DOCKER_BUILDKIT="${DOCKER_BUILDKIT:-0}" ;;
esac

# HCE image ref for BuildKit: on ARM, use local tag (BuildKit's TLS resolver
# doesn't respect insecure-registries → x509 on CN-only certs). On x86, use the
# full registry ref directly (x86 BuildKit resolves it locally after pre-pull;
# the local-tag workaround was only needed for ARM). Legacy builder always uses
# the full registry ref (it respects insecure-registries natively).
if [ "${DOCKER_BUILDKIT}" = "1" ] && [ "${ARCH}" = "aarch64" ]; then
  HCE_REF="${LOCAL_HCE_TAG}"
else
  HCE_REF="${HCE_BASE_IMAGE}"
fi

# ---- common base-image build-args (multi-arch) -----------------------------
# HCE_BASE_IMAGE uses HCE_REF (local tag for BuildKit, full ref for legacy).
# TARGETARCH (GOARCH) drives the exporters stage's per-arch sha256 selection.
BASE_ARGS=(
  --build-arg "HCE_BASE_IMAGE=${HCE_REF}"
  --build-arg "TARGETARCH=${GOARCH}"
  --build-arg "BASE_IMAGE_SHA=${BASE_IMAGE_SHA:-}"
  --build-arg "DEBIAN_VERSION=bookworm"
  --build-arg "BUILD_JOBS=${BUILD_JOBS}"
  --build-arg "CARGO_JOBS=${CARGO_JOBS}"
)

# ---- per-type target image, Dockerfile and extra build-args ----------------
case "${IMAGE_TYPE}" in
  compute)
    TARGET_IMAGE="${REGISTRY}/compute-node-${PG_VERSION}:${IMAGE_TAG}"
    DOCKERFILE="${WORKSPACE}/.build_config/lakebase-neon/compute-node.Dockerfile"
    BUILD_ARGS=("${BASE_ARGS[@]}" --build-arg "PG_VERSION=${PG_VERSION}")
    ;;
  storage)
    TARGET_IMAGE="${REGISTRY}/neon:${IMAGE_TAG}"
    DOCKERFILE="${WORKSPACE}/.build_config/lakebase-neon/neon-storage.Dockerfile"
    BUILD_ARGS=("${BASE_ARGS[@]}")
    # Legacy builder: use full registry ref (respects insecure-registries)
    BUILD_ARGS+=(--build-arg "BUILD_TOOLS_IMAGE=${BUILD_TOOLS_REGISTRY}/build-tools:${BUILD_TOOLS_TAG}")
    ;;
  build_tool)
    TARGET_IMAGE="${BUILD_TOOLS_REGISTRY}/build-tools:${IMAGE_TAG}"
    DOCKERFILE="${WORKSPACE}/.build_config/lakebase-neon/build-tools.Dockerfile"
    BUILD_ARGS=("${BASE_ARGS[@]}")
    ;;
  *)
    echo "[build] WARNING: Unknown IMAGE_TYPE '${IMAGE_TYPE}', defaulting to compute" >&2
    TARGET_IMAGE="${REGISTRY}/compute-node-${PG_VERSION}:${IMAGE_TAG}"
    DOCKERFILE="${WORKSPACE}/.build_config/lakebase-neon/compute-node.Dockerfile"
    BUILD_ARGS=("${BASE_ARGS[@]}" --build-arg "PG_VERSION=${PG_VERSION}")
    ;;
esac

# ---- Per-stage parallelism caps (differentiated C/C++ vs Rust) ------------
# BuildKit runs 10+ stages in parallel. Without caps each make/cargo uses all
# 16 cores → 160+ threads competing for 16 cores / 32G RAM → OOM → node
# reclamation ("Agent was disconnected").
#
# C/C++ (gcc/cmake) threads are light (~300 MB each), but plv8/v8 is heavier
# (~1 GB). Rust (rustc) threads are heavy (~1 GB each).
# BUILD_JOBS=8: ~8 compile stages × 8 = 64 C/C++ threads (~20 GB)
# CARGO_JOBS=4: ~4 cargo stages × 4 = 16 Rust threads (~16 GB)
# Total ≈ 36 GB — EXCEEDS 32G on paper; safe only because not all stages
# peak simultaneously. If OOM occurs, fall back to j6/j3 or upgrade class.
BUILD_JOBS="${BUILD_JOBS:-8}"    # C/C++ (make -j, cmake --build -j)
CARGO_JOBS="${CARGO_JOBS:-4}"    # Rust (cargo build/pgrx, via CARGO_BUILD_JOBS)
echo "[build] BUILD_JOBS = ${BUILD_JOBS} (C/C++), CARGO_JOBS = ${CARGO_JOBS} (Rust)"

# ---- diagnostic: check Docker daemon config (insecure-registry?) -----------
echo "[build] --- docker daemon.json ---"
cat /etc/docker/daemon.json 2>/dev/null || echo "[build] (no daemon.json found)"
echo "[build] --- docker info (insecure registries) ---"
docker info 2>/dev/null | grep -A5 -i "insecure" || echo "[build] (no insecure-registry configured)"
echo "[build] --- docker version ---"
docker version 2>/dev/null | head -10 || true

# Clean residual Docker state from previous failed builds.
# Previous builds left 52.73GB of stale layers → disk full → "unexpected EOF".
docker system prune -f 2>/dev/null || true

# ---- cargo cache (CloudBuild binary cache bridge) ---------------------------
# Build machines are NOT reused → Docker layer cache and --mount=type=cache are
# lost between builds. CloudBuild binary cache persists workspace dirs to EFS,
# so we use it to bridge cargo cache across builds:
#   1. Binary cache restores build-cache/cargo/ from EFS at build start (if exists)
#   2. compute-node.Dockerfile COPYs build-cache/cargo/.cargo/ into the image
#   3. After build, we extract the updated .cargo/ back to build-cache/cargo/
#   4. Binary cache saves build-cache/cargo/ to EFS at build end
# This caches: cargo-pgrx binaries (4 versions), cargo registry downloads.
CARGO_CACHE_DIR="${WORKSPACE}/build-cache/cargo/.cargo"
if [ "${IMAGE_TYPE}" = "compute" ]; then
  echo "[build] initializing cargo cache dir: ${CARGO_CACHE_DIR}"
  mkdir -p "${CARGO_CACHE_DIR}/registry" "${CARGO_CACHE_DIR}/bin" "${CARGO_CACHE_DIR}/git"
  # Ensure .gitkeep exists so COPY in Dockerfile doesn't fail on first build
  for d in registry bin git; do
    [ -f "${CARGO_CACHE_DIR}/${d}/.gitkeep" ] || touch "${CARGO_CACHE_DIR}/${d}/.gitkeep"
  done
fi

# ---- optional registry-backed build cache ---------------------------------
CACHE_ARGS=()
if [ -n "${CACHE_FROM:-}" ]; then
  docker pull "${CACHE_FROM}" 2>/dev/null && \
    CACHE_ARGS+=(--cache-from "${CACHE_FROM}") || \
    echo "[build] CACHE_FROM pull failed; full rebuild"
fi

# ---- optional extra build-args (space-separated "KEY=VAL KEY=VAL") --------
EXTRA_ARGS=()
if [ -n "${EXTRA_BUILD_ARGS:-}" ]; then
  for a in ${EXTRA_BUILD_ARGS}; do EXTRA_ARGS+=(--build-arg "${a}"); done
fi

echo "[build] IMAGE_TYPE  = ${IMAGE_TYPE}"
echo "[build] target image= ${TARGET_IMAGE}"
echo "[build] dockerfile  = ${DOCKERFILE}"
echo "[build] buildkit    = ${DOCKER_BUILDKIT}"
[ ${#CACHE_ARGS[@]} -gt 0 ] && echo "[build] cache-from  = ${CACHE_FROM:-}" || echo "[build] cache        = disabled"

# ---- Pre-pull base images (workaround for BuildKit TLS resolver) -----------
# BuildKit's embedded TLS resolver may reject the HCE registry's CN-only
# certificate (x509: certificate relies on legacy Common Name field, use SANs
# instead) even though the Docker daemon's puller accepts it via
# insecure-registries in daemon.json (known BuildKit issue in some Docker
# versions). Pre-pulling puts the image in the local store so BuildKit's
# FROM resolves locally without a network call.
#
# Collect ALL base images this Dockerfile uses (HCE + build-tools for storage).
PRE_PULL_IMAGES=()
PRE_PULL_IMAGES+=("${HCE_BASE_IMAGE}")
if [ "${IMAGE_TYPE}" = "storage" ] && [ -n "${BUILD_TOOLS_TAG:-}" ]; then
  PRE_PULL_IMAGES+=("${BUILD_TOOLS_REGISTRY}/build-tools:${BUILD_TOOLS_TAG}")
fi

NEED_INSECURE=0
for img in "${PRE_PULL_IMAGES[@]}"; do
  echo "[build] pre-pulling: ${img}"
  if ! docker pull "${img}" 2>&1 | tail -3; then
    echo "[build] pre-pull failed for ${img}"
    NEED_INSECURE=1
  fi
done

if [ "${NEED_INSECURE}" = "1" ]; then
  echo "[build] attempting to configure insecure-registry..."
  if sudo test -w /etc/docker 2>/dev/null; then
    sudo python3 -c "
import json, sys
reg = 'registry-cbu.huawei.com'
try:
    cfg = json.load(open('/etc/docker/daemon.json'))
except Exception:
    cfg = {}
regs = cfg.setdefault('insecure-registries', [])
if reg not in regs:
    regs.append(reg)
json.dump(cfg, open('/etc/docker/daemon.json', 'w'), indent=2)
print('[build] added', reg, 'to insecure-registries')
"
    sudo systemctl restart docker 2>/dev/null || sudo service docker restart 2>/dev/null || true
    sleep 3
    for img in "${PRE_PULL_IMAGES[@]}"; do
      docker pull "${img}" 2>&1 | tail -3 || true
    done
  else
    echo "[build] no sudo access; if build fails with x509/SAN error, ask the"
    echo "[build] CloudBuild team to add registry-cbu.huawei.com to insecure-registries"
    echo "[build] in /etc/docker/daemon.json on this build machine."
  fi
fi

# Retag pre-pulled HCE to local tag (ARM + BuildKit only). ARM BuildKit's TLS
# resolver doesn't respect insecure-registries → needs local tag for local
# resolution. x86 BuildKit and legacy builder resolve the full registry ref
# fine (x86: fresh pull resolves locally; legacy: respects insecure-registries).
if [ "${DOCKER_BUILDKIT}" = "1" ] && [ "${ARCH}" = "aarch64" ]; then
  echo "[build] retagging HCE to local tag for ARM BuildKit local resolution..."
  docker tag "${HCE_BASE_IMAGE}" "${LOCAL_HCE_TAG}" 2>/dev/null && echo "[build] tagged ${LOCAL_HCE_TAG}" || echo "[build] WARN: failed to tag ${LOCAL_HCE_TAG}"
fi

set -x
docker build \
  "${BUILD_ARGS[@]}" \
  "${EXTRA_ARGS[@]}" \
  "${CACHE_ARGS[@]}" \
  --progress=plain \
  -f "${DOCKERFILE}" \
  -t "${TARGET_IMAGE}" \
  "${WORKSPACE}"

# ---- extract cargo cache for binary cache persistence ----------------------
# Build the cargo-cache-collector stage (reuses cached layers from main build)
# and extract the updated .cargo/ directory (registry + installed cargo-pgrx
# 0.16.1 binary). This is saved to build-cache/cargo/ by CloudBuild binary cache.
# Only for compute (the stage only exists in compute-node.Dockerfile).
if [ "${IMAGE_TYPE}" = "compute" ]; then
  echo "[build] extracting cargo cache for binary cache persistence..."
  CARGO_CACHE_STAGE_TAG="cargo-cache-extract:tmp"
  # Pass same BUILD_ARGS so BuildKit matches cached layers from main build
  docker build \
    "${BUILD_ARGS[@]}" \
    --target cargo-cache-collector \
    --progress=plain \
    -f "${DOCKERFILE}" \
    -t "${CARGO_CACHE_STAGE_TAG}" \
    "${WORKSPACE}" 2>&1 | tail -5 || true

  if docker image inspect "${CARGO_CACHE_STAGE_TAG}" >/dev/null 2>&1; then
    docker rm -f cargo-extract 2>/dev/null || true
    docker create --name cargo-extract "${CARGO_CACHE_STAGE_TAG}" >/dev/null 2>&1 || true
    # Extract contents of .cargo/ (registry + bin + git + config.toml) directly
    # into CARGO_CACHE_DIR (using /. to copy contents, not the dir itself)
    rm -rf "${CARGO_CACHE_DIR}"
    mkdir -p "${CARGO_CACHE_DIR}"
    docker cp "cargo-extract:/home/nonroot/.cargo/." "${CARGO_CACHE_DIR}/" 2>/dev/null || \
      echo "[build] WARN: failed to extract .cargo/ from intermediate stage"
    docker rm -f cargo-extract 2>/dev/null || true
    # Ensure .gitkeep files exist for next build's COPY
    for d in registry bin git; do
      mkdir -p "${CARGO_CACHE_DIR}/${d}"
      touch "${CARGO_CACHE_DIR}/${d}/.gitkeep"
    done
    echo "[build] cargo cache extracted to ${CARGO_CACHE_DIR}"
    du -sh "${CARGO_CACHE_DIR}" 2>/dev/null || true
  else
    echo "[build] WARN: cargo-cache stage image not found; skipping extraction"
  fi
fi
