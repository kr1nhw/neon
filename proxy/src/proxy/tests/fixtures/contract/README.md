# 准入访问控制契约 fixture（access-control.json）

本目录的 `access-control.json` 是**逐字副本**，真源在 LakeBase-admin 仓：
`lakebase-admin-main/src/test/resources/contract/access-control.json`。该文件由 admin 侧
`ContractAccessControlFixtureTest` 生成并逐字段校验，Proxy 只消费，不在此处编辑。

## 更新流程（改契约时按序执行）

1. admin：改 `ContractAccessControlFixtureTest#test_exportAccessControlFixture` 的构造，用
   `-Dcontract.accessControl.refresh=true` 重写基线，提交基线 diff 与测试改动。
2. admin：改同文件顶部的哈希常量 `FIXTURE_SHA256_LF`。
3. 本仓：把 admin 侧 fixture 原样复制到本目录（不格式化、不重排键序）。
4. 本仓：改 `tests/contract_fixture_hash_test.rs` 的 `ACCESS_CONTROL_FIXTURE_SHA256`；字段或用例集合变化时
   同步 `AUTH_GUARD_KEYS`、`QUOTA_KEYS`、`CASE_NAMES`。
5. 两仓对拍（合入前置，失败即阻断）。把 admin 侧 fixture 的绝对路径交给
   `LKB_ADMIN_CONTRACT_FIXTURE`，跑同目录用例 `fixture_matches_the_admin_repository_copy`：

   ```powershell
   $env:LKB_ADMIN_CONTRACT_FIXTURE = 'D:\path\to\LakeBase-admin\lakebase-admin-main\src\test\resources\contract\access-control.json'
   cargo test -p proxy --offline fixture_matches_the_admin_repository_copy
   ```

   用例把两份文件都做 CRLF→LF 归一化后逐字节比较；不一致时断言消息给出两侧 SHA-256 与第一处
   差异的字节偏移，先按偏移定位再重抄，不要手改 fixture 凑哈希。变量未设置时用例打印一行跳过并
   返回，因此默认跑（CI、离线开发）不依赖 admin 检出。
6. 两仓跑绿：admin
   `mvn -o -s <settings> -pl lakebase-admin-main -am test '-Dtest=ContractAccessControlFixtureTest'
   '-DfailIfNoTests=false' '-Dsurefire.failIfNoSpecifiedTests=false'`，本仓 `cargo test -p proxy --offline`。

## 合入顺序（跨仓）

admin `!332` → admin `!333` → neon `!85`。真源在 admin：本仓的逐字副本、`ACCESS_CONTROL_FIXTURE_SHA256`
与第 5 步的两仓对拍都以 admin 侧基线为准，因此 admin 两笔先合入，neon 侧才有可比对的基线；顺序颠倒会
让本仓的哈希常量对着旧基线校验，两侧流水线必有一条红。

## 哈希口径

常量 = fixture 的 **LF 规范化字节** SHA-256，与 git blob 的 SHA-256 相同（仓库按 LF 入库）。Windows
检出会把工作区换成 CRLF，两侧测试都先做 CRLF→LF 归一化再比对，同一常量跨平台成立。

## CI 如何拦漂移

- 本仓：`.cloudbuild/lakebase-neon-codecov.yml` → `build_codecov.sh` 按变更文件跑 `cargo test -p proxy`。
  哈希常量必须与 fixture 同改，`.rs` 改动会触发 `contract_fixture_hash_test` 模块执行；断言失败计入
  `Coverage-Report/test_detail.json` 的 failures，由 DT 门禁判定。
- admin：`.cloudbuild/codecov.yml` 跑 `mvn ... test -DskipTests=false` 生成 DT 报告，同一常量在那里校验。
- fixture 单边被改、或两侧常量不一致，两条流水线必有一条红。
- 两仓对拍（第 5 步）依赖 `LKB_ADMIN_CONTRACT_FIXTURE` 指向 admin 检出，构建机的 CI 工作区里没有
  admin 仓，因此它不进默认跑：合入前按第 5 步在本地或发布前脚本里执行一次，结果随 MR 记录。
