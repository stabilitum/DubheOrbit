# 四库身份域升级与验收

当前为待验证实现。尚无构建、压测或恢复演练结论，禁止以本文代替发布验收。

## 数据归属与提交边界

| 所在库 | 归属 | 访问方式 |
| --- | --- | --- |
| device_manage | device_manage_owner 维护 data、api、audit | RDaemon 负责用户目录、部门、授权、资产和业务写入 |
| device_manage | adms_auth_owner 维护 auth、identity、auth_audit | IdentityExecutor 通过 adms_auth_app 调用白名单函数，拥有独立连接池、Unix Socket 和事件队列 |
| adms_snmp | 监控执行面 | 采集与告警权威数据 |
| adms_storage | 存储执行面 | 文件与副本 |
| adms_idcl | 脚本执行面 | 脚本及状态 |

主库业务角色具有三个身份写入口。写入 IAM 时行触发器在当前事务内记录租户、主体、操作者和前后版本。未消费的变更记录会在提交时令事务回滚。同一主体存在未结算写入时再次推进会收到版本冲突。客户端丢失 COMMIT 响应时先核对实际结果。

- identity.commit_password 在同一事务内完成新建或改密。IdentityExecutor 在业务写事务前读取历史、执行密码策略和 Argon2id 计算，再写入两分钟有效的私有准备表。准备记录绑定操作 UUID、操作者和用户名，改密额外绑定主体与原版本。激活时复核当前有效密码策略。未消费材料过期后由 cleanup_expired 清理，准备表不参与旧库导入。
- identity.sync_credentials 批量同步无密码变更，撤销登录证明、会话和票据。
- identity.revoke_credentials 批量核对删除前的租户及凭据版本，撤销会话和票据并删除凭据。登录证明和密码历史随外键级联删除。

普通租户准备材料绑定租户。公开注册还要绑定邀请编号，写入时重新锁定并校验有效邀请。平台代管已有客户时在准备前解析目标租户，开通新租户和平台账号时以平台作用域及有效操作者会话为限。三个写入口均复核已登录操作者的会话摘要、锁屏、期限、凭据版本和租户代次。匿名入口仅允许有邀请的新建。

角色授权和范围修改按成员 ID 顺序加锁，通过实际更新结果同步原版本。仅修改角色名称和备注不撤销会话。角色功能、有效接口及覆盖规则变更按角色归属推进租户目录版本。公共功能映射变更仍推进全局版本。已退役的批量删除接口保持关闭。

旧主库决议函数已撤销业务角色执行权，旧认证协议只保留在历史测试夹具中。准备材料不在主库业务表、Redis、响应和业务日志中保存。

仍由业务接口执行操作权限检查，数据库镜像一致性检查不能替代完整授权。现有登录版本和授权版本依然联动。完整的版本拆分和其他业务 Schema 迁移尚未完成。

## 旧账本核验

仅在恢复副本或已停写的维护窗口操作。旧发布介质和独立归档的 SHA-256 清单必须覆盖账本内的全部文件，包含 schema.postgres.sql，文件名不带目录。清单自身摘要从受控发布记录取得。不能用当前仓库重新生成清单证明历史内容。缺少可信记录时停止补录。以下命令默认回滚，人工复核后显式追加 --commit 才会补齐缺失值并约束非空。它不执行历史 SQL，也不能证明当时实际执行的字节与发布介质相同。

~~~bash
python3 -m unittest discover -s scripts/database
python3 scripts/database/attest_ledger.py "$ARCHIVE_SQL" "$ARCHIVE_MANIFEST" "$APPROVED_SHA256"
~~~

## 开发与生产隔离

开发引导阶段临时授予 identity.bootstrap_credential，执行成功后立即撤权。生产安装不授予此权限。开发引导失败时保持服务停止，撤销该授权后再排查。生产安装要求账本已核验并完成目录迁移。只在恢复副本核对过历史账本与上个发布版本后，按以下顺序单独应用新增的语句级触发器迁移。使用仓库根目录下的受控发布文件，不要改写已登记版本。

~~~bash
set -e
for file in 20270306_directory_batches.postgres.sql 20270307_role_members.postgres.sql; do
psql -Xw -h /var/run/postgresql -p 5432 -U postgres -d device_manage -1 -v ON_ERROR_STOP=1 \
  -v db_owner=device_manage_owner -v migration_name="$file" -v migration_file="$PWD/scripts/sql/$file" \
  -v migration_sha256="$(sha256sum "scripts/sql/$file" | cut -d ' ' -f 1)" \
  -c "SET LOCAL lock_timeout='5s'" -f scripts/sql/common/apply-migration.psql
done
~~~

开发环境沿用全量重建入口。主库由原有初始化器创建一次。身份初始化器只安装身份对象。部署生成主库随机口令并经受管文件传入，仓库配置仅留占位符。旧配置中的真实口令须由管理人员轮换，并检查历史制品。旧服务 adms-auth-executor 停用，新服务为 adms-identity-executor，配置段 identityExecutor，环境变量 IDENTITY_EXECUTOR_CONFIG，Socket 为 /run/devicemanage/identity-executor/control.sock。保留 adms-auth 用户和 adms-auth-client 用户组。就绪响应同时提供新旧字段。

生产环境不得运行 reset-development.sh、重新播种或重新执行 bootstrap-credential。以下仅供 PostgreSQL 15 同机同集群旧版本的离线演练，必须先在恢复副本验证。管理员使用本机 postgres 身份，从项目根目录执行。任何输入库版本或列顺序不同均停止，禁止直接改表绕过检查。

1. 记录应用版本、数据库快照、WAL 位置、密钥版本、角色和 ACL。完成隔离恢复并校验四个业务库及旧认证库。核对已发布迁移的可信摘要，历史账本缺摘要时停止自动升级。主库使用与本版本兼容的迁移顺序，单独审查 20270306_directory_batches.postgres.sql 和 20270307_role_members.postgres.sql，此时不执行。不要重放历史 API 基线。
2. 关闭写入口，排空请求与旧凭据决议、准备记录和在途事件，停止所有写进程。确认没有后台登录、会话续期或清理任务。保留原配置、会话摘要密钥、主库和旧认证库备份。安装空身份域会立即启用主库写约束，安装后不可启动旧写服务。
3. 确认停写并完成最终备份后，按上文命令核验旧账本，再应用 20270306_directory_batches.postgres.sql 和 20270307_role_members.postgres.sql，最后执行身份安装和默认回滚演练。安装脚本只接受已有低权限角色与空身份域，成功后不得再次安装。导入工具持有源表共享锁和目标表排他锁，按主键顺序复读 COPY 内容并在内存中比较摘要。复制敏感列时须使用受控终端并关闭会记录数据行的诊断功能。源库不删除。脚本不适用于在线增量同步。

~~~bash
bash scripts/database/install-identity.sh
python3 scripts/database/import-identity.py
~~~

4. 在备份、演练与维护窗口均确认后，使用以下提交与核对命令。提交响应中断先核对目标表，禁止直接重试或清空目标。切换配置到 device_manage，保留 adms_auth_app 和原会话密钥。隔离旧缓存命名空间。新版本先只读启动，校验租户隔离、登录、会话、影子访问、凭据历史、审计及队列。写验证使用独立演练环境。

~~~bash
python3 scripts/database/import-identity.py --commit
psql -X -d device_manage -f scripts/database/identity-cutover.psql
~~~

5. 任一主键或版本差异、越权、串租户、撤销失效、已提交写丢失、未解释的 5xx 或超时立即停止放量。建议以连续两个一分钟窗口 P95 超出目标或复制延迟超过 5 秒作为暂停线。正常及故障场景分开统计。恢复时间以演练实测为准。
6. 开放写入前可恢复切换前的主库快照、原服务和原连接配置，重新核对旧库并清理隔离缓存。开放写入后先停写并保全新库，按最新一致恢复点前向修复。当前没有自动反向增量迁移，不能仅切回旧服务或恢复旧快照，否则会丢失已提交写入。未完成双向演练前不得正式放量。

## 基线与验收

在线租户授权与版本读取分别调用 api.permits_request 和 api.directory_stamp，均使用运行角色和事务级租户上下文。后台预热与影子会话保留独立路径。验收时对照相同主体、授权版本、部门和租户代次的新旧结果，确认显式拒绝优先、停用租户和过期会话无法读取、连接复用不会带入上一请求身份。函数外层 EXPLAIN 只给出调用成本，内部 SQL 计划另按同参数、相同运行角色和租户上下文采集。

生产安装需核对 api.lock_identity_realm 仅允许业务属主和身份属主执行。身份属主可使用 api Schema 并调用该函数，运行账号无权直接调用。安装后执行 identity-cutover.psql 核对，旧决议和旧角色批量更新函数不得重新授予业务运行账号。

baseline.psql 只读采集对象、角色、ACL、索引与累计统计。分别在测量前后采集，按相同 stats_reset 计算增量。WAL 为集群级数据，须记录其他负载。directory.psql 要求专用 adms_iam_bench 空白测试库，已通过独立夹具加载主库结构、日期迁移和种子，尚未安装身份触发器。仅在隔离集群执行。回滚不撤回序列消耗、统计信息与 WAL。脚本生成 10 组每组 1 万用户、500 部门、200 角色、3 万绑定。普通租户每人一个主部门，系统租户额外有 5000 条非主部门关系。执行计划仅反映 SQL，不能用于 HTTP 验收。

~~~bash
psql -X -d device_manage -f scripts/database/baseline.psql
psql -X -d adms_iam_bench -v page="$(cat RDaemon/src/modules/iam/directory-page.sql)" -v roles="$(cat RDaemon/src/repository/role-summaries.sql)" -f scripts/benchmark/directory.psql
python3 -m unittest discover -s scripts/benchmark
~~~

HTTP 工具仅访问 127.0.0.1。使用已授权的本机隔离夹具，在受控环境变量 ADMS_BENCH_COOKIES 传入测试会话，每行一个 Cookie 请求头值，禁止写入仓库或命令历史。端口使用实际后端端口。标签 legacy、core、identity 仅用于记录对照组，不会自动改变后端版本。每轮预热 120 秒、测量 600 秒，共三轮。客户端记录完整 HTTP、调度排队、端到端耗时、失败及丢弃数。失败或丢弃即不通过。开环为固定到达，闭环为固定客户端数。需确认压测端未饱和。

~~~bash
python3 scripts/benchmark/iam.py --port "$ADMS_BACKEND_PORT" --label identity --clients 100 --rps 0
python3 scripts/benchmark/iam.py --port "$ADMS_BACKEND_PORT" --label identity --clients 100 --rps 1000
~~~

另记录物理资源、数据库参数、服务端排队、SQL 与连接池、Redis 工作集和分接口命中率。冷启动、热缓存、缓存绕过、故障分别运行。缓存命中 P95/P99 目标为 5/10 ms，回源为 20/40 ms。默认覆盖用户首页、部门树、角色列表。resources 场景覆盖当前用户权限、设备和凭据分页，按整条请求 20/40 ms 验收，不推断缓存来源。尚需另测 90/10 混合流量、跨租户对照、100 项角色变更、100 节点移动和批处理。不得把混合百分位当成缓存命中或回源结果。

## 按来源验收

只在隔离的压测构建启用 Cargo feature iam-benchmark。默认关闭。禁止在对外构建启用。后端最外层请求中间件记录进入后至获得已序列化 JSON 响应之间的微秒数，包含内部排队、鉴权、数据库和缓存，不含网络传输及连接进入应用前的排队。客户端另记完整 HTTP 与调度排队。后台预热也会增加平台概况的 directory 累计计数，验收按压测端独立样本进行。

~~~bash
python3 scripts/benchmark/iam.py --port "$ADMS_BACKEND_PORT" --label identity --clients 100 --rps 1000 --require-source hit
python3 scripts/benchmark/iam.py --port "$ADMS_BACKEND_PORT" --label identity --clients 100 --rps 1000 --require-source origin
python3 scripts/benchmark/iam.py --port "$ADMS_BACKEND_PORT" --label identity --clients 100 --rps 1000 --suite resources --require-source request
~~~

首组启用读取缓存，第二组在独立实例关闭读取缓存，保持安全 Redis 正常。分别再用 --rps 0 测量闭环。每轮每接口至少 1000 条指定来源样本，缺少来源或服务端计时、超限、失败或丢弃均不能通过。未加 --require-source 仅生成报告。用户列表命中后仍实时读取获准的联系方式。Redis 存在登录名、昵称、部门和角色信息，必须限制网络、凭据及备份访问，泄露时按租户身份信息泄露处理。缓存不可用时回源并发上限暂按主池一半设置，等待超过 12 ms 会拒绝请求。

回源拥塞时同进程同键等待最多 8 ms，等待计入 12 ms 的回源排队预算。等待者复核当前版本，只复用不超过 1 MiB 的序列化结果。coalesced 单独计数，压测按回源统计。上述时间和容量为初始参数，尚未压测。success_fractions 的分母是每个接口的成功请求数，必须同时检查 failures、unaccounted 和丢弃数。

### 混合会话负载

将测试夹具提供的 CSRF 标记通过 ADMS_BENCH_CSRF 逐行传入，顺序与 ADMS_BENCH_COOKIES 一致。两者均不得记录在命令行、报告或仓库中。

只在本机隔离环境使用可丢弃的测试会话。每十个请求中有九次目录读取和一次 POST /api/v1/auth/activity。需启用滑动续期，使用普通会话，每次成功续期都会修改会话和相关审计状态。结束后由隔离环境销毁测试会话。仅返回成功但缺少 renewed 标记时验收失败。该场景不能替代业务写入测试。

~~~bash
python3 scripts/benchmark/iam.py --port "$ADMS_BACKEND_PORT" --label identity --suite mixed --allow-test-renewals --require-source hit
~~~

## SNMP 样本独立升级

仅限已完成设备归属迁移的同版本库。先备份并在恢复副本预估旧表、分区副本、ID 登记、最新值、索引和 WAL 空间。停止采集、退役、配置和告警写入，使用本机维护身份执行。脚本取得排他锁，首次默认回滚，手动提交前对比旧表、最新值、告警结果及归属隔离。演练回滚仍会产生 WAL 和磁盘负载。

~~~bash
psql -Xw -h /var/run/postgresql -U postgres -d adms_snmp -f scripts/database/install-samples.psql
psql -Xw -h /var/run/postgresql -U postgres -d adms_snmp -v commit_samples=true -f scripts/database/install-samples.psql
~~~

新表按 UTC 毫秒分区，预建当月前后各十二个月。维护窗口由库属主调用 telemetry.create_months，首参为 UTC 月初日期，第二参为 1 到 36 个月。超界数据进入默认分区。若默认分区已有该月样本，须先在停写副本演练迁出及回填，建分区失败时维持原表。禁止直接截断、摘除或删除分区，会破坏全局 ID 和最新值。当前删除路径只支持整台设备退役。统计函数按需计算 5 分钟或小时桶，单次最多 31 天，仅对成功的普通十进制文本求数值统计。

旧表 telemetry.sample_archive 仅供受限核对，退役不会自动清理该历史副本。按数据保留与隐私要求在开放写入前处理归档。切换前失败整笔回滚，提交后开放写入前可恢复备份及旧执行器。恢复写入后原归档不含新样本，须停写保全新库并核对增量，不能直接切回。
