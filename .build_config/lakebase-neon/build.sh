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
#   HCE_IMAGE_TAG    HCE base image tag                        (default: 2.0.2607.1)
#   BUILD_TOOLS_TAG  build-tools image tag                    (storage only;
#                                                              default: pinned)
#
# Opt-in build-speed enhancements (no effect when unset):
#   DOCKER_BUILDKIT   force BuildKit on/off, defaults to 1 (cache mounts, parallel
#                     multi-stage build, TARGETARCH auto-injection)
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
HCE_IMAGE_TAG="${HCE_IMAGE_TAG:-2.0.2607.1}"

# ---- image tag: release => version; otherwise version+timestamp -------------
if [ "${build_type:-}" = "release" ]; then
  IMAGE_TAG="${VERSION}"
else
  IMAGE_TAG="${VERSION}.${CID_BUILD_TIME}"
fi

IMAGE_TYPE="${IMAGE_TYPE:-compute}"
REGISTRY="registry-cbu.huawei.com/lakebase/neondatabase"

# ---- common base-image build-args (multi-arch) -----------------------------
# HCE base images are named hce_x86_64 / hce_aarch64; TARGETARCH (GOARCH) drives
# the exporters stage's per-arch sha256 selection.
BASE_ARGS=(
  --build-arg "HCE_ARCH=${ARCH}"
  --build-arg "HCE_IMAGE_TAG=${HCE_IMAGE_TAG}"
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
    [ -n "${BUILD_TOOLS_TAG:-}" ] && BUILD_ARGS+=(--build-arg "BUILD_TOOLS_TAG=${BUILD_TOOLS_TAG}")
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

# ---- BuildKit (cache mounts, parallel multi-stage, TARGETARCH auto-inject) --
export DOCKER_BUILDKIT="${DOCKER_BUILDKIT:-1}"

# ---- Per-stage parallelism caps (differentiated C/C++ vs Rust) ------------
# BuildKit runs 10+ stages in parallel. Without caps each make/cargo uses all
# 16 cores → 160+ threads competing for 16 cores / 32G RAM → OOM → node
# reclamation ("Agent was disconnected").
#
# C/C++ (gcc/cmake) threads are light (~300 MB each), but plv8/v8 is heavier
# (~1 GB). Rust (rustc) threads are heavy (~1 GB each).
# BUILD_JOBS=4: ~8 compile stages × 4 = 32 C/C++ threads ≈ 10 GB
# CARGO_JOBS=2: ~4 cargo stages × 2 = 8 Rust threads ≈ 8 GB
# Total ≈ 18 GB on 32G — safe headroom.
BUILD_JOBS="${BUILD_JOBS:-4}"    # C/C++ (make -j, cmake --build -j)
CARGO_JOBS="${CARGO_JOBS:-2}"    # Rust (cargo build/pgrx, via CARGO_BUILD_JOBS)
echo "[build] BUILD_JOBS = ${BUILD_JOBS} (C/C++), CARGO_JOBS = ${CARGO_JOBS} (Rust)"

# Clean residual Docker state from previous failed builds.
# Previous builds left 52.73GB of stale layers → disk full → "unexpected EOF".
docker system prune -f 2>/dev/null || true

# ---- optional registry-backed build cache ---------------------------------
# docker build (not buildx) does NOT support --cache-to. Use inline cache instead:
#   --build-arg BUILDKIT_INLINE_CACHE=1  → embeds cache metadata in the image
#   --cache-from <image>                  → imports cache from a previously built image
# A stable-tagged cache image (buildcache-${IMAGE_TYPE}:latest) is tagged locally
# during build. On same-machine rebuilds, docker pull finds the local image (or the
# registry copy if pushed externally) and --cache-from reuses layers.
# NOTE: we do NOT push the cache image from build.sh — it interferes with
# CloudBuild's hwcloud_artifact metadata collection (metadataStatus: NO-RESULT).
CACHE_IMAGE="${REGISTRY}/buildcache-${IMAGE_TYPE}:latest"
[ -n "${CACHE_FROM:-}" ] && CACHE_IMAGE="${CACHE_FROM}"
CACHE_ARGS=()
# Pull previous cache image (ignore failure on first build)
docker pull "${CACHE_IMAGE}" 2>/dev/null && \
  CACHE_ARGS+=(--cache-from "${CACHE_IMAGE}") || \
  echo "[build] no cache image yet (first build); full rebuild"

# ---- optional extra build-args (space-separated "KEY=VAL KEY=VAL") --------
EXTRA_ARGS=()
if [ -n "${EXTRA_BUILD_ARGS:-}" ]; then
  for a in ${EXTRA_BUILD_ARGS}; do EXTRA_ARGS+=(--build-arg "${a}"); done
fi

echo "[build] IMAGE_TYPE  = ${IMAGE_TYPE}"
echo "[build] target image= ${TARGET_IMAGE}"
echo "[build] dockerfile  = ${DOCKERFILE}"
echo "[build] buildkit    = ${DOCKER_BUILDKIT}"
[ ${#CACHE_ARGS[@]} -gt 0 ] && echo "[build] cache-from  = ${CACHE_IMAGE}" || echo "[build] cache        = none (first build)"
echo "[build] cache-image = ${CACHE_IMAGE}"

# ---- Pre-pull base image (workaround for BuildKit TLS resolver) ------------
# BuildKit's embedded TLS resolver may reject the HCE registry's CN-only
# certificate (x509: certificate relies on legacy Common Name field, use SANs
# instead) even though the Docker daemon's puller accepts it via
# insecure-registries in daemon.json (known BuildKit issue in some Docker
# versions). Pre-pulling puts the image in the local store so BuildKit's
# FROM resolves locally without a network call.
BASE_IMAGE="registry-cbu.huawei.com/hce_docker/hce_${ARCH}:${HCE_IMAGE_TAG}"
echo "[build] pre-pulling base image: ${BASE_IMAGE}"
if ! docker pull "${BASE_IMAGE}" 2>&1 | tail -3; then
  echo "[build] pre-pull failed; attempting to configure insecure-registry..."
  # Try adding the registry to the daemon's insecure-registries list (needs
  # root; CloudBuild agents may grant sudo to the build user).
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
    docker pull "${BASE_IMAGE}" 2>&1 | tail -3 || true
  else
    echo "[build] no sudo access; if build fails with x509/SAN error, ask the"
    echo "[build] CloudBuild team to add registry-cbu.huawei.com to insecure-registries"
    echo "[build] in /etc/docker/daemon.json on this build machine."
  fi
fi

set -x
# BUILDKIT_INLINE_CACHE=1 embeds cache metadata in the image so the next build
# can import it via --cache-from. The cache image (stable tag) is also tagged
# locally for same-machine rebuilds.
# NOTE: do NOT docker push the cache image here — pushing an extra ~1.5GB image
# after build interferes with CloudBuild's hwcloud_artifact metadata collection
# (metadataStatus: NO-RESULT). Cross-machine cache reuse is handled by pulling
# the cache image from registry at the start of the next build.
docker build \
  --build-arg "BUILDKIT_INLINE_CACHE=1" \
  "${BUILD_ARGS[@]}" \
  "${EXTRA_ARGS[@]}" \
  "${CACHE_ARGS[@]}" \
  --progress=plain \
  -f "${DOCKERFILE}" \
  -t "${TARGET_IMAGE}" \
  -t "${CACHE_IMAGE}" \
  "${WORKSPACE}"
