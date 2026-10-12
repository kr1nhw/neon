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
#   CACHE_FROM        image ref for --cache-from (auto-derived if unset; the
#                     previous build's image in the registry is used as cache
#                     source; set to "none" to force a full rebuild)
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
BUILD_TOOLS_TAG="${BUILD_TOOLS_TAG:-1.0.1.20260928094153}"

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
if [ "${build_type:-}" = "release" ]; then
  IMAGE_TAG="${VERSION}.${ARCH}"
else
  IMAGE_TAG="${VERSION}.${CID_BUILD_TIME}.${ARCH}"
fi

IMAGE_TYPE="${IMAGE_TYPE:-compute}"
REGISTRY="registry-cbu.huawei.com/lakebase/neondatabase"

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
    BUILD_ARGS+=(--build-arg "BUILD_TOOLS_IMAGE=registry-cbu.huawei.com/lakebase/neondatabase/build-tools:${BUILD_TOOLS_TAG}")
    ;;
  build_tool)
    TARGET_IMAGE="${REGISTRY}/build-tools:${IMAGE_TAG}"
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

# ---- registry-backed build cache (previous image as cache source) ----------
# CloudBuild uses pooled build machines — each build lands on a different
# machine, so local Docker cache does NOT survive across builds. The solution:
# use the PREVIOUS build's image (already in the registry) as --cache-from.
# BuildKit compares layer-by-layer history; unchanged layers (pg-build,
# cargo-chef-cook, V8/onnxruntime) are reused, only neon source is rebuilt.
#
# A fixed cache tag (e.g. neon:cache.x86_64) is pushed by POST_BUILD's
# hwcloud_artifact on every build, so CACHE_FROM always points to the latest.
# Set CACHE_FROM=none to force a full rebuild.
if [ -z "${CACHE_FROM+x}" ] && [ "${DOCKER_BUILDKIT}" = "1" ]; then
  case "${IMAGE_TYPE}" in
    compute)
      CACHE_FROM="${REGISTRY}/compute-node-${PG_VERSION}:cache.${ARCH}" ;;
    storage)
      CACHE_FROM="${REGISTRY}/neon:cache.${ARCH}" ;;
    # build_tool: single-stage, rarely changes → no cache benefit
  esac
  echo "[build] CACHE_FROM auto-derived: ${CACHE_FROM:-none}"
fi

CACHE_ARGS=()
if [ "${DOCKER_BUILDKIT}" = "1" ] && [ -n "${CACHE_FROM:-}" ] && [ "${CACHE_FROM}" != "none" ]; then
  echo "[build] pulling cache source: ${CACHE_FROM}"
  if docker pull "${CACHE_FROM}" 2>/dev/null; then
    CACHE_ARGS+=(--cache-from "${CACHE_FROM}")
    echo "[build] cache source pulled, will reuse matching layers"
  else
    echo "[build] cache source not found (first build?), full rebuild"
  fi
fi

# BUILDKIT_INLINE_CACHE=1 embeds cache metadata in the output image, so the
# NEXT build can use THIS image as --cache-from (even with plain `docker build`).
if [ "${DOCKER_BUILDKIT}" = "1" ]; then
  EXTRA_ARGS+=(--build-arg "BUILDKIT_INLINE_CACHE=1")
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
[ ${#CACHE_ARGS[@]} -gt 0 ] && echo "[build] cache-from  = ${CACHE_FROM:-}" || echo "[build] cache        = disabled (legacy builder or first build)"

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
  PRE_PULL_IMAGES+=("registry-cbu.huawei.com/lakebase/neondatabase/build-tools:${BUILD_TOOLS_TAG}")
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

# Tag a fixed cache tag locally so POST_BUILD's hwcloud_artifact can push it.
# The cache tag (e.g. neon:cache.x86_64) is listed in the yml's POST_BUILD
# alongside the timestamped tag; hwcloud_artifact checks local existence via
# `docker images -q` before pushing, so the tag must exist locally.
# build_tool has no cache tag (single-stage, no cache benefit).
case "${IMAGE_TYPE}" in
  compute)
    CACHE_TAG="${REGISTRY}/compute-node-${PG_VERSION}:cache.${ARCH}" ;;
  storage)
    CACHE_TAG="${REGISTRY}/neon:cache.${ARCH}" ;;
  *)
    CACHE_TAG="" ;;
esac
if [ -n "${CACHE_TAG}" ]; then
  docker tag "${TARGET_IMAGE}" "${CACHE_TAG}"
  echo "[build] tagged cache: ${CACHE_TAG}"
fi
