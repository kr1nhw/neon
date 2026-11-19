//! Redis 连接层的独立测试类。
//!
//! 覆盖 US2026110700039（lakebase-proxy DFX 加固）为 LakeBase Redis 增加的能力：
//! - `--redis-cluster` 开关：Cluster 客户端 + Cluster 下关闭 PubSub 通知任务
//! - 静态凭据（`--redis-plain` 或 CSMS 解析出的 Redis URL）的可用性与 clone 语义
//! - 未建连时各命令入口的错误，避免把"没连上"误报成 Redis 服务端错误
//!
//! 用例放在 `proxy::tests` 这棵已有测试类目录下（与 `mitm.rs`、`read_only_test.rs` 同级），
//! 因为被测项的 `is_cluster` / `supports_pubsub` / `credentials_refreshed` 都是
//! crate 内可见，无法用 `proxy/tests/` 下的集成测试触达。
//!
//! 除 `connect_fails_fast_when_nothing_listens` 会向本机一个已关闭的端口发起一次
//! 必然失败的连接外，其余用例都不发起真实网络连接。

use redis::ErrorKind;
use redis::aio::ConnectionLike;

use crate::redis::connection_with_credentials_provider::ConnectionWithCredentialsProvider;
use crate::redis::kv_ops::RedisKVClient;

/// CSMS 解析出的 Redis URL 走的正是静态凭据这条路径（账号密码直接来自 URL）。
const STATIC_REDIS_URL: &str = "redis://lakebase:secret@127.0.0.1:6379";

fn static_client(cluster: bool) -> ConnectionWithCredentialsProvider {
    ConnectionWithCredentialsProvider::new_with_static_credentials(STATIC_REDIS_URL, cluster)
}

fn assert_not_connected(err: &redis::RedisError) {
    assert_eq!(err.kind(), ErrorKind::IoError);
    assert!(
        err.to_string().contains("Connection not established"),
        "unexpected error: {err}"
    );
}

// ------------------------------------------------------------ 拓扑选择

#[test]
fn single_node_keeps_pubsub_enabled() {
    let client = static_client(false);
    assert!(!client.is_cluster());
    assert!(
        client.supports_pubsub(),
        "单节点 Redis 必须保留 PubSub 通知任务（用于失效 project_info 缓存）"
    );
}

#[test]
fn cluster_disables_pubsub() {
    let client = static_client(true);
    assert!(client.is_cluster());
    assert!(
        !client.supports_pubsub(),
        "Cluster 连接没有单一 PubSub 流，通知任务必须关闭"
    );
}

#[test]
fn topology_flags_are_independent_of_credentials_shape() {
    // 无账号密码的 URL（内网免密实例）与 TLS 的 rediss:// 都要能构造出来，
    // 并且拓扑仍由 cluster 参数决定
    for url in [
        "redis://127.0.0.1:6379",
        "rediss://lakebase:secret@redis.example.com:6379",
    ] {
        let single = ConnectionWithCredentialsProvider::new_with_static_credentials(url, false);
        assert!(!single.is_cluster(), "url={url}");
        assert!(single.supports_pubsub(), "url={url}");

        let cluster = ConnectionWithCredentialsProvider::new_with_static_credentials(url, true);
        assert!(cluster.is_cluster(), "url={url}");
        assert!(!cluster.supports_pubsub(), "url={url}");
    }
}

// ------------------------------------------------------------ 静态凭据（CSMS 密码）

#[test]
fn static_credentials_are_available_immediately() {
    // 静态 URL 的账号密码不需要异步刷新，构造完即视为可用
    assert!(static_client(true).credentials_refreshed());
    assert!(static_client(false).credentials_refreshed());
}

#[test]
fn clone_preserves_cluster_mode() {
    // clone 出来的连接必须沿用同一套拓扑，否则 Cluster 部署会退化成单节点
    assert!(static_client(true).clone().is_cluster());
    assert!(!static_client(false).clone().is_cluster());
}

#[test]
fn clone_of_static_credentials_stays_available() {
    // 修复点：clone 曾无条件把 credentials_refreshed 置为 false，
    // 使静态凭据的克隆体被误判为"凭据尚未刷新"
    let client = static_client(false);
    assert!(client.clone().credentials_refreshed());
    assert!(client.clone().clone().credentials_refreshed());
}

#[test]
fn clone_starts_without_a_shared_connection() {
    let client = static_client(true);
    let cloned = client.clone();
    // 克隆体不共享 socket，未建连时 db 一律视为 0
    assert_eq!(client.get_db(), 0);
    assert_eq!(cloned.get_db(), 0);
}

#[test]
fn get_db_is_zero_before_connect_for_both_topologies() {
    // 单节点与 Cluster 都实现 ConnectionLike::get_db，未建连时统一返回 0
    assert_eq!(static_client(false).get_db(), 0);
    assert_eq!(static_client(true).get_db(), 0);
}

#[test]
fn kv_client_delegates_cluster_mode() {
    // kv_ops 层需要把 cluster 语义透出去（决策点、指标、PubSub 开关都依赖它）
    let client = RedisKVClient::new(static_client(true));
    assert!(client.is_cluster());
    assert!(client.credentials_refreshed());
}

// ------------------------------------------------------------ PubSub 关闭

#[tokio::test]
async fn pubsub_is_rejected_for_cluster() {
    let client = static_client(true);
    match client.get_async_pubsub().await {
        Ok(_) => panic!("Cluster 连接不应提供 PubSub"),
        Err(err) => assert!(
            err.to_string()
                .contains("PubSub is not supported with Redis Cluster connections"),
            "unexpected error: {err}"
        ),
    }
}

// ------------------------------------------------------------ 未建连时的命令入口

#[tokio::test]
async fn command_before_connect_is_rejected_locally_for_single_node() {
    let mut client = static_client(false);
    let cmd = redis::cmd("PING");
    let err = client
        .send_packed_command(&cmd)
        .await
        .expect_err("未建连时发送命令必须失败");
    assert_not_connected(&err);
}

#[tokio::test]
async fn command_before_connect_is_rejected_locally_for_cluster() {
    let mut client = static_client(true);
    let mut cmd = redis::cmd("GET");
    cmd.arg("some-key");
    let err = client
        .send_packed_command(&cmd)
        .await
        .expect_err("未建连时发送命令必须失败");
    assert_not_connected(&err);
}

#[tokio::test]
async fn pipeline_before_connect_is_rejected_locally_for_single_node() {
    let mut client = static_client(false);
    let mut pipeline = redis::pipe();
    pipeline.cmd("PING");
    let err = client
        .send_packed_commands(&pipeline, 0, 1)
        .await
        .expect_err("未建连时发送 pipeline 必须失败");
    assert_not_connected(&err);
}

#[tokio::test]
async fn pipeline_before_connect_is_rejected_locally_for_cluster() {
    let mut client = static_client(true);
    let mut pipeline = redis::pipe();
    pipeline.cmd("PING");
    let err = client
        .send_packed_commands(&pipeline, 0, 1)
        .await
        .expect_err("未建连时发送 pipeline 必须失败");
    assert_not_connected(&err);
}

#[tokio::test]
async fn connection_like_trait_reports_not_connected() {
    // ConnectionWithCredentialsProvider 也通过 ConnectionLike 被直接使用
    // （redis::Cmd::query_async / Pipeline::query_async），这条路径同样要报本地错误
    let mut client = static_client(true);

    let cmd = redis::cmd("PING");
    let err = client
        .req_packed_command(&cmd)
        .await
        .expect_err("未建连时 ConnectionLike 必须失败");
    assert_not_connected(&err);

    let mut pipeline = redis::pipe();
    pipeline.cmd("PING");
    let err = client
        .req_packed_commands(&pipeline, 0, 1)
        .await
        .expect_err("未建连时 ConnectionLike pipeline 必须失败");
    assert_not_connected(&err);
}

// ------------------------------------------------------------ 建连失败

#[tokio::test]
async fn connect_fails_fast_when_nothing_listens() {
    // 取一个刚被释放的本机端口：连接必然被拒绝，验证 connect() 把错误抛出来
    // 而不是 panic，也验证凭据可用性标志不受建连失败影响。
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().expect("local addr").port()
    };

    let mut client = ConnectionWithCredentialsProvider::new_with_static_credentials(
        format!("redis://127.0.0.1:{port}"),
        false,
    );
    assert!(client.credentials_refreshed());

    let err = client
        .connect()
        .await
        .expect_err("端口无人监听时必须返回错误");
    assert!(
        !err.to_string().is_empty(),
        "连接错误信息不能为空，否则日志里无法定位"
    );
    assert!(
        client.credentials_refreshed(),
        "静态凭据本身是可用的，建连失败不应改变该标志"
    );
}

// ------------------------------------------------------------ 配置错误

#[test]
#[should_panic(expected = "static configured redis credentials should be a valid format")]
fn invalid_static_url_panics_at_startup() {
    // 配置错误必须在启动阶段暴露，而不是拖到第一条查询才失败。
    // 注意：`redis://` 前缀可以省略（会按默认 scheme 补全），
    // 因此这里用错误的 scheme 构造非法配置。
    let _client = ConnectionWithCredentialsProvider::new_with_static_credentials(
        "http://127.0.0.1:6379",
        true,
    );
}
