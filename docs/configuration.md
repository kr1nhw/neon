# 加密与密钥管理配置指南

> 适用范围：neon 仓的加密功能（WAL-at-rest + Layer-at-rest）与密钥管理
> （DEW KMS / storage_controller key service / lakebase-ops）。
> 完整设计见外部文档仓库 `neon-encryption-doc`（`lakebase-design.md` /
> `docs/unified-encryption/design.md`）；本文件只描述"需要配置什么、谁来配、怎么配"。

## 1. 配置原则（安全默认 + fail-fast）

1. **安全默认**：加密默认开启（`enabled=true`），不提供"默认关闭"的不安全缺省
2. **无开发/测试回退**：默认/生产路径禁止使用硬编码测试密钥；测试密钥仅存在于显式 `testing` feature 构建
3. **fail-fast**：必要配置缺失或校验不通过 → 组件启动直接失败退出（清单见 §5）
4. **敏感配置不入 git**：AK/SK、token、密钥库 DSN 经环境变量或权限受限文件（chmod 600）注入

## 2. 责任划分

| 环节 | 责任人 |
|---|---|
| 华为云 DEW 开通、CMK 创建、IAM 授权、AK/SK | 平台/安全管理员 |
| lakebase-ops 管理面（KMS 凭据、GaussDB enc_key、密钥注册） | 部署/运维 |
| 节点 key-service 参数（safekeeper / pageserver） | 部署/运维 |
| 本地开关/测试 | 开发者（仅 testing feature 构建） |

## 3. 节点侧配置（safekeeper / pageserver）

| 组件 | 配置方式 | 校验规则 |
|---|---|---|
| safekeeper | `--enable-encryption`（默认开，已落地）+ `--key-service-url` | 开启加密时 key-service URL 必填，缺失 → 启动失败；**禁止回退硬编码测试密钥**；开发/测试用 `--enable-encryption=false` 显式关闭 |
| pageserver | `--key-service-url` | **待跟进（见 §6）**：当前未配置时 layer 保持明文，不强制失败 |

- 节点不直连 DEW：`--kms-config` 已从代码移除；明文 DEK 经 storage_controller key service 拉取（`GET /internal/tenant-keys/{neon_tenant_id}/versions/{key_version}`）
- KeyCache 参数经启动参数可配（见 §5）：`--key-cache-capacity` /
  `--key-cache-ttl-seconds` / `--key-cache-ttl-jitter-seconds` /
  `--key-cache-sweep-interval-seconds`（默认 1024 / 3600s / 300s / 60s）
- 本地开发/测试关闭加密：dev 工具（neon_local / docker-compose）不再硬编码
  - `.neon/config` 的 `safekeepers[]` 支持 `encryption = "default|enabled|disabled"` 与
    `key_service_url`（也可 `neon_local init --safekeeper-encryption=disabled` 写入）；
    pageserver 侧 `NeonLocalInitPageserverConf` / `pageserver.toml` 支持 `key_service_url`
  - 运行时环境变量覆盖通道（严格校验，非法值 fail-fast）：`NEON_SAFEKEEPER_ENCRYPTION`
    （default|enabled|disabled）、`NEON_SAFEKEEPER_KEY_SERVICE_URL`、`NEON_PAGESERVER_KEY_SERVICE_URL`
    （仅 http/https）
  - `neon_local safekeeper start -e/--safekeeper-extra-opt` 保留为显式运维通道（透传、不校验，
    优先级最高）
- 节点 → SC 请求鉴权（应用 JWT，B17）：签发方（控制面/管理面）持 Ed25519 私钥签发
  `scope=admin` 的 JWT；SC 以 `--public-key '<PEM 公钥内容>'`（或环境变量 `PUBLIC_KEY`）
  配置公钥做入站校验（未配置时无鉴权，仅限 dev）；节点以 `--key-service-token-file <文件>`
  指定令牌文件，请求时注入 `Authorization: Bearer <token>`。token 文件权限建议 0600，
  且不进入日志

## 4. 管理面侧配置（storage_controller / lakebase-ops）

| 配置项 | 必填 | 说明 |
|---|---|---|
| `kms_endpoint` / `project_id` / `ak` / `sk` / `tdk_key_id` | 是 | lakebase-ops 持有，节点不持有；缺失或 KMS 连通性/密钥存在性校验失败 → 拒绝注册密钥 |
| 密钥库（storage_controller 元数据库 `lakebase_keys` / `tenant_key_mapping`） | 是 | 不可达或初始化失败 → storage_controller 拒绝启动 |
| 密钥注册接口 | 是 | `PUT /internal/lakebase-keys/{lakebase_tenant_id}/versions/{key_version}`、`PUT /internal/tenant-key-mapping/{neon_tenant_id}`，由 lakebase-ops 调用 |

## 5. 启动 fail-fast 校验清单

| 组件 | 必要配置 | 校验规则 |
|---|---|---|
| safekeeper | 加密默认开启；key service：`--key-service-url` | 缺失 → 启动失败；禁止回退硬编码测试密钥（测试密钥仅 `testing` feature 构建） |
| pageserver | key service：`--key-service-url`（加密默认开启） | **待跟进**：当前缺失 → 明文运行（见 §6），需改为启动失败 |
| lakebase-ops（管理面） | `kms_endpoint`、`project_id`、`ak`、`sk`、`tdk_key_id` | 缺失或 KMS 连通性/密钥存在性校验失败 → 拒绝注册密钥/启动 |
| storage_controller | 密钥库 `lakebase_keys` / `tenant_key_mapping` 可达 | 表不可达或初始化失败 → 拒绝启动 |
| 缓存参数 | `--key-cache-capacity` > 0 等 | 非法值 → 启动校验失败 |

## 6. 当前实现与安全默认目标的差距

| 项 | 目标（本文档） | 当前实现 |
|---|---|---|
| 加密开关默认 | 默认开启 | safekeeper `--enable-encryption` 已默认开启；pageserver 仍为配置 key-service 才加密（待跟进） |
| 缺 key-service 配置 | 启动失败退出 | safekeeper 已 fail-fast（不回退测试密钥）；pageserver 未配 key-service 仍为明文（待跟进） |
| 缓存参数 | 可配置 | `--key-cache-*` 参数可配（默认 1024 / 3600s / 300s / 60s） |

## 7. k8s 部署落地要点

| 凭据 | 存放 | 保护要求 |
|---|---|---|
| 签发私钥（Ed25519） | 签发服务（控制面/管理面），**不进 SC/节点 pod** | 云 KMS / HSM / Vault，不落盘明文，访问审计 |
| 公钥 PEM | SC pod，Secret 挂载 | 公开无风险 |
| 应用 JWT（`scope=admin`） | 节点 pod，Secret 挂载 | 短有效期（如 1h/24h）、0600、只读、不进日志 |

- **k8s Secret 卷挂载为 tmpfs（内存文件系统）**：token 不写节点磁盘，无磁盘暴露面；
- **token 轮换**：签发新 JWT → 更新 Secret → 节点每次请求前重读文件，无需重启；
- **私钥/公钥轮换**：`SwappableJwtAuth` 支持热换公钥；过渡期可让 SC 配置公钥目录，同时保留新旧公钥；
- **网络兜底**：NetworkPolicy 只放行 ps/sk pod → SC 端口的流量，作为 JWT 之外的第二层；
- **Secret 静态加密**：生产建议启用云 KMS 加密 etcd 中的 Secret，或用 External Secrets / SOPS 管理。

## 8. 参考

- 配置总表与 fail-fast 清单：[neon-encryption-doc/docs/lakebase-design.md](../neon-encryption-doc/docs/lakebase-design.md) §5.1
- 统一加密方案：[neon-encryption-doc/docs/unified-encryption/design.md](../neon-encryption-doc/docs/unified-encryption/design.md)
