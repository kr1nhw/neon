# 修改~/.cargo/config.toml

WORKSPACE=$(
  cd $(dirname $0/)/../..
  pwd
)

echo ${WORKSPACE}

# 根据 build_type 计算最终镜像版本
if [ "$build_type" = "release" ]; then
  IMAGE_TAG="${VERSION}"
else
  IMAGE_TAG="${VERSION}.${CID_BUILD_TIME}"
fi

# 默认 IMAGE_TYPE 为 compute
IMAGE_TYPE="${IMAGE_TYPE:-compute}"

# 根据 IMAGE_TYPE 设置不同的构建参数
case "${IMAGE_TYPE}" in
  compute)
    TARGET_IMAGE="registry-cbu.huawei.com/lakebase/neondatabase/compute-node-v17:${IMAGE_TAG}"
    DOCKERFILE="${WORKSPACE}/.build_config/lakebase-neon/compute-node.Dockerfile"
    BUILD_ARGS="--build-arg BASE_IMAGE_SHA=${BASE_IMAGE_SHA} --build-arg DEBIAN_VERSION=bookworm --build-arg PG_VERSION=v17"
    ;;
  storage)
    TARGET_IMAGE="registry-cbu.huawei.com/lakebase/neondatabase/neon:${IMAGE_TAG}"
    DOCKERFILE="${WORKSPACE}/.build_config/lakebase-neon/neon-storage.Dockerfile"
    BUILD_ARGS="--build-arg BASE_IMAGE_SHA=${BASE_IMAGE_SHA} --build-arg DEBIAN_VERSION=bookworm"
    ;;
  build_tool)
    TARGET_IMAGE="registry-cbu.huawei.com/lakebase/neondatabase/build-tools:${IMAGE_TAG}"
    DOCKERFILE="${WORKSPACE}/.build_config/lakebase-neon/build-tools.Dockerfile"
    BUILD_ARGS="--build-arg BASE_IMAGE_SHA=${BASE_IMAGE_SHA} --build-arg DEBIAN_VERSION=bookworm"
    ;;
  *)
    echo "WARNING: Unknown IMAGE_TYPE '${IMAGE_TYPE}', defaulting to compute"
    TARGET_IMAGE="registry-cbu.huawei.com/lakebase/neondatabase/compute-node-v17:${IMAGE_TAG}"
    DOCKERFILE="${WORKSPACE}/.build_config/lakebase-neon/compute-node.Dockerfile"
    BUILD_ARGS="--build-arg BASE_IMAGE_SHA=${BASE_IMAGE_SHA} --build-arg DEBIAN_VERSION=bookworm --build-arg PG_VERSION=v17"
    ;;
esac

echo "Building image type: ${IMAGE_TYPE}"
echo "Target image: ${TARGET_IMAGE}"
echo "Dockerfile: ${DOCKERFILE}"

docker build ${BUILD_ARGS} --progress=plain -f "${DOCKERFILE}" -t "${TARGET_IMAGE}" .