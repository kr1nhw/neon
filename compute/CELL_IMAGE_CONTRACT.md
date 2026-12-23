# 镜像契约：`compute-cell-v17` 基础镜像

Shared Compute Cell 的 cell 镜像（`lakeon/deploy/docker/Dockerfile.compute-cell`）是在本目录
`compute-node.Dockerfile` 产出的镜像之上做的**薄层叠加**。cell 侧的 agent 用的是**写死的路径**，
不接受 manifest 指定（这是安全约束，不是偷懒），所以基础镜像一旦改路径，cell 会直接起不来。

**P0 对 `neon` 仓库没有代码改动**：`p0-implementation-plan.md` §0.1 把 neon 的 P0 职责定为
"基础镜像 + 不强制打 Rust/C 补丁"；附录 D 列的四处上游补丁（`walproposer.c`、
`communicator.c`、`compute_tools/src/{spec,config}.rs`、`proxy/.../cplane_proxy_v1.rs`）
都是 **P1** 起的活。本文件只是把"基础镜像必须保持什么"写成可核对的清单。

## 基础镜像必须提供的固定路径

| 路径 | 谁在依赖 | 说明 |
|---|---|---|
| `/usr/local/bin/compute_ctl` | `compute-agent/lakeon_compute_agent/neon.py::NeonLaunch.unit_spec` | argv 由 `runtime_artifacts` 拼出；cell 里 `runtime_artifacts=/usr/local`，故正好是 `/usr/local/bin/compute_ctl` |
| `/usr/local/v17/bin/postgres` | 同上 `--pgbin` | cell 清单把 `postgres_binary` 留空时必须回落到这里 |
| `<artifacts>/lib` 与 `<artifacts>/v17/lib` | `sandbox.py::unit` 的 `LD_LIBRARY_PATH` | 两个目录都要存在；缺一个不影响启动但会让扩展加载失败 |
| `/usr/bin/bwrap` | `sandbox.py::unit`（argv[0] 硬编码） | **基础镜像里没有**，由 cell 层安装并软链补上 |
| `/usr/bin/psql` | `readiness.py::psql_query`（psycopg 不可用时的回落） | 基础镜像装在 `/usr/local/bin`，由 cell 层软链 |

`compute-cell-v17` 这一层还会**删除**基础镜像里的 In-Pod 连接池与每 PG exporter
（`/usr/local/bin/pgbouncer`、`/bin/{postgres_exporter,pgbouncer_exporter,sql_exporter}` 及其配置）：
cell 里连接池收敛到 `neon/proxy` 共享 TX Pool，指标收敛到 `cell-agent :3090/metrics`，
留着它们会为每个租户多起一个进程和一个端口。若基础镜像改名这些文件，cell 层的 `rm -f` 会静默失效
——**新增或改名这类 per-Pod 守护进程时，请同时更新 `Dockerfile.compute-cell` 的删除清单**。

## 2026-12-16 实测的镜像事实（决定了 cell 层必须自己装什么）

`docker run --entrypoint bash lakeon-compute-v17:c18`：

```text
base   = Rocky Linux 8.9 (Green Obsidian)      ← 不是 Debian；cell 层的包安装已做成 apt/dnf 双支
dnf    = /usr/bin/dnf        apt-get = 缺失
python3 python bwrap nft conntrack tini ip = 全部缺失
/usr/local/bin    = compute_ctl createdb initdb pg_config pg_ctl pg_dump pg_isready pg_restore postgres psql
/usr/local/v17/bin = clusterdb createdb createuser ...
neon*.so            = 0（该镜像的 PG17 树内没有 neon 扩展）
```

两条直接影响：

1. **cell 层不能假设 `apt-get`**。上游 `compute-node.Dockerfile` 是 Debian，Lakeon 自己构建的
   `lakeon-compute-v17` 是 Rocky，`Dockerfile.compute-cell` 因此按 `apt-get`/`dnf` 分支安装同一组包。
2. **`neon.max_file_cache_size` 在这个镜像里不可用**（`neon*.so` 计数 0）。M9 v2 因此只能测到
   "不含 LFC、不含 `compute_ctl`" 的地板（28 MiB，见
   `lakeon/docs/compute/evidence/p0-cell-gates-2026-12-16.md` §5.2）。
   要把地板的最后两个未知量补齐，需要基础镜像里带上 neon 扩展并让 `compute_ctl` 能在控制面上下文里起来。

## 升级时的核对清单

1. 新镜像的 `/usr/local/bin/compute_ctl`、`/usr/local/v17/bin/postgres` 仍存在且可执行；
2. `/usr/local/lib`、`/usr/local/v17/lib` 仍存在；
3. 没有重新引入 In-Pod pgbouncer / per-PG exporter，或已更新 cell 层的删除清单；
4. `Dockerfile.compute-cell` 的 `ARG BASE_IMAGE` 换成新镜像的 **digest**（按 digest 钉住，不要用 tag）。
