# ADMS-V1 / AuroraDeviceManage

ADMS-V1 是一个面向设备资产管理、远程连接、SNMP 监控、告警自动化和 IAM 权限治理的一体化运维控制平台。

实时远程控制台按画布尺寸自动适配：RDP 请求动态分辨率更新，SSH/Telnet 请求终端尺寸更新，VNC 按服务端能力调整并在本地等比适配。尺寸变化以 150ms 窗口合并，录像回放仅本地缩放。RDP 设备关闭证书校验时下发 `ignore-cert`；开启时，`app.env=dev` 使用原生 `cert-tofu` 首次信任自签证书并保存至 FreeRDP 的 HOME，后续拒绝证书变更，其他环境使用严格 CA 校验。首次信任无法排除首次连接遭冒充，测试证书应通过可信渠道核对；破坏性全量部署清理 runtime 后会重新建立首次信任。连接握手支持完整 RDP 参数列表并回送协议版本。连接服务使用受管 runtime 目录作为可写 HOME，不扩大 systemd 文件系统权限。

公共表格分页由共享的 `TablePagination` 组件统一渲染，使用 `.adms-table-pagination` 与 `.adms-page-control` 布局类保持总数、页码和跳页控件一致。Linux CI 校验生产 CSS 产物，浏览器场景验证分页交互，避免只在开发环境正常。

浏览器刷新时经 `/users/me` 核验会话。首屏菜单和个人资料在 10 秒内复用本次响应，按会话和身份切换版本隔离。主动刷新资料时重新请求，退出和切换身份时清空内存缓存。租户详情抽屉完成退场后恢复打开按钮，重开时重新核对运营归属。

RDP 普通证书和证书变更回调共用设备策略：关闭校验仅允许当前会话，不改写已保存的信任记录。Linux CI 用临时 TLS 服务验证严格拒绝、首次信任持久化、重连、变更拒绝以及显式忽略后的信任记录保持。

正式 RDP 会话启用 FileExchanger 驱动器重定向，试连及其他协议不启用。RDaemon 从受管 guacd socket 的父目录下发可信运行根；guacd 通过 drive-ephemeral 在其中创建 0700 随机会话目录，正常断开关闭句柄并递归清理，不跟随符号链接、不删除运行根。单文件上限 500 MiB，会话累计写入（含扩容）预算 1 GiB，删除文件不恢复预算；空间或额度不足只拒绝文件操作。浏览器提供画布拖拽上传、状态栏任务中心（显示上传或下载队首进度，空闲时也可打开最近记录），以及 Download 文件夹自动下载。异常强杀进程可能留下临时目录，由受管运行目录清理流程处理；共享盘不作为持久存储。Linux CI 调用真实 RDP 库验证隔离、越界、限额及清理。

录像内容审计对 FileExchanger 双向传输按文件记录，单文件上限与共享盘相同（500 MiB），不按扩展名过滤。大文件分块加密存储，只有完整结束的流才发布下载清单；下载操作逐次鉴权，服务端按序读取分块并返回二进制。小文件和历史内联正文仍可下载。历史超限记录可查看尚在保留期内的文件名、类型和来源帧范围，不能从已丢弃的审计正文还原文件。

设备内联密码在现有设备写入授权内加密保存至凭据表，并与设备事务绑定；编辑时空密码保留已有绑定。旧版本未保存的密码无法恢复，需重新填写或绑定有效凭据。Windows `DOMAIN\user` 拆为域与用户名，UPN 保持原样。Gateway 明确声明图像能力，保留 `ready` 后剩余数据并以二进制透明转发；前端收到同步且完成有效画布刷新后才显示已连接。RDP 内置通道随插件链接，构建时验证依赖加载。

设备接入协议与 SNMP 监控独立：关闭监控时可不提供 community；启用 SNMP v1/v2c 时必须提供新 community 或复用执行面已保存的密文，缺失返回 400。保存监控仍需独立的 `assets.device.monitoring.update` 一次性授权，关闭监控不会删除既有凭据。

`main` 分支是 Rust 后端重构主线，重构已完成主要功能面：后端控制面为 `RDaemon/`（Rust 2024 + axum + PostgreSQL），旧 Java Spring Boot 后端 `Daemon/` 已从主线移除。

远端仓库：

```text
代码主仓：https://192.168.40.210/adms/v1.git
文档 Wiki：https://192.168.40.210/adms/v1.wiki.git
```

设计文档和部署手册位于独立 Wiki。执行面说明、数据库迁移清单和可执行契约随主仓一同发布。

## 目录结构

主仓当前跟踪的顶层内容：

- `RDaemon/`：Rust 后端控制面，分层 `domain` / `repository` / `service` / `modules` / `security` / `infrastructure` / `plugin`。
- `Web/`：React + Vite + TypeScript 管理控制台，包管理器版本见 `Web/package.json`。
- `固定 Bash adapter/`：生命周期运维平面（安装、部署适配、诊断的命令行入口）。
- `Plugins/`：执行面集合，各自独立进程与数据库边界：
  - `Plugins/baseConnection/`：远程连接插件，承载 Guacamole/guacd 的 SSH、RDP、VNC 能力（基于上游 guacamole-server 1.6.0，包含受管发布所需的内置 RDP 通道链接修复）。
  - `Plugins/snmpWatcher/`：自研 C worker，承载 SNMP v1/v2c/v3 的 GET/WALK、Trap 接收与预处理；同目录的 `snmp-executor` 独立拥有 `adms_snmp`，通过 Unix socket 接收不可变配置快照、样本/Trap、触发规则、告警状态机、动作外发件箱和短期 CredentialLease 请求。
  - `Plugins/notificationExecutor/`：独立通知执行面，统一承接 SMTP、固定 HTTPS Webhook 与通用 HTTPS SMS adapter；调用方只提交签名通知意图，不跨库访问外发件箱。
  - `Plugins/identityExecutor/`：身份执行面，与 IAM 共用主库，独立拥有身份接口、认证状态和审计队列；执行登录限流、Argon2id 校验、login proof 与 Session 签发/验证/续期/撤销。
    影子登录通过 `manage_shadow_session` 绑定父会话、目标租户、用户及凭据版本。每次访问同时检查身份库绑定、父登录及主库辖区。退出先撤销业务库绑定，再关闭身份库绑定。单侧残留记录无法恢复访问，身份库记录随父会话清理。当前账号的角色、功能点、主部门和展示资料在同一个主库快照读取。
    RDaemon 使用签名 IPC 的 `claim_identity_events` 领取最多 64 条认证事件信封，业务库按事件 UUID 去重入账后用 `ack_identity_events` 确认。租约 30 秒，写入失败按指数退避重试，10 次失败后可通过身份库 `api.replay_outbox_dead_letter` 重放。身份审计正文保留在身份库。
  - `Plugins/storageExecutor/`：独立存储执行面，独占 `adms_storage`；执行对象存储的目标/副本策略与生命周期操作。
  - `Plugins/recordingsManager/`：平级录像执行面，负责 raw 补读、内容审计、服务端视频重建、分段编码与导出。
- `scripts/sql/`：PostgreSQL schema、seed、初始化脚本与日期化迁移脚本；迁移适用状态见 [`scripts/sql/MIGRATIONS.md`](scripts/sql/MIGRATIONS.md)。
- `scripts/install/`：安装期脚本。`adms-deploy-adapter.sh` 由 CI 作业 `deploy:full` 以 root 调用（安装 GitLab 私有 CA、root-owned 固定 Bash adapter、受限 sudoers）；`init-server.sh` 用于按主机情况初始化系统依赖。
- `scripts/release/`：发版与制品封存辅助脚本。
- `scripts/nginx/`：手工 Nginx 部署模板与带校验、备份、回滚的安装脚本。
- `scripts/security/password-hash/`：手工生成 Argon2id PHC 密码 hash 的独立工具。
- `.gitlab/`：CI 流水线定义、部署/发版/校验脚本、systemd 与 Web 服务配置模板。
- `Tests/`：本地测试与模拟器素材，属**本地工程资产**，不进入远端主线（其说明见 Wiki 的[上手指南](../ADMS-V1.wiki/03-onboarding/Onboarding-Guide)）。
- `conf.yml`：集中配置源，RDaemon 启动时读取。
- `../Certs/`：项目根目录的测试 CA 与 GitLab 私有 CA；不属于代码主仓，RDaemon 自身不加载证书或私钥。

不进入远端主线：`Daemon/`（已删除）、`Docs/`、`Reference/`、`Tests/`、`scripts/config/`（本地 Windows 编排脚本）、`node_modules/`、`dist/`、`RDaemon/target/`、插件 runtime 与临时产物。

## 功能模块与实现状态

RDaemon 的访问级别与 op-token 标记来自 [API_ENDPOINTS](RDaemon/src/security/api_catalog.rs)。每次 MR 的 `verify:rdaemon` 作业直接从同一份 Rust 常量导出 `.ci-logs/api-catalog.md`。未登记的 `/api/v1/**` 请求返回 403。

| 模块 | 路由前缀 | 状态 |
| --- | --- | --- |
| 认证与注册 | `/auth` | 已完成。captcha 由 RDaemon 前置校验；IdentityExecutor 执行登录限流、Argon2id、login proof 和 Session 签发/验证/续期/撤销；RDaemon 每次按主库当前 IAM 状态与 `authz_version` 复核，并继续签发 op-token 和处理邀请码注册。 |
| IdentityExecutor | Unix socket | 认证状态的唯一权威 module：独占凭据、登录尝试、公开入口 IP 限流、一次性 login proof、Session/Ticket、nonce 与认证审计。IPC 同时校验 `peer_cred`/`actorId`、action allowlist、HMAC、时间窗和幂等请求 ID；Session token 由 IdentityExecutor 生成且数据库只保存 HMAC 摘要，原始 token 只在签发响应返回一次。身份私有表保存在主库的 auth Schema。密码材料由执行器预先计算，业务事务一次性消费引用并同步身份版本与会话撤销。 |
| 用户中心 | `/users`、`/user-center` | 个人信息读取与更新、自助改密、头像上传和头像读取已实现；改密先校验旧密码再推进 `authz_version`，资料更新与改密都消费一次性 op-token。 |
| IAM 治理 | `/usage` | 已完成。用户、用户组、角色、权限编译、邀请码全套读写。 |
| 资产管理 | `/my-assets` | 已完成。凭据、节点、设备 CRUD，设备 SNMP 监控配置。 |

| 远程连接 | `/remote`、`/ws/connection` | RDaemon 负责会话鉴权和连接计划，Gateway 直接向 IdentityExecutor 消费一次性 ticket；Base-Connection Gateway 统一承载 SSH、Telnet、RDP、VNC 数据面。旧 `/ws/base-connection` 固定返回 JSON 410，不保留可用 alias。SFTP 仍为显式未实现的独立文件传输能力。 |
| SNMP 监控 | `/snmp` | 已完成。runner 配置、OID 库导入、配置下发与 worker 探活；活动配置、样本和 Trap 由 `adms_snmp` 权威保存。 |
| 告警与自动化 | `/snmp/triggers`、`/snmp/action-rules`、`/alerts` | 已完成。触发规则、告警状态和动作外发件箱以 `adms_snmp` 为权威；RDaemon 仅保留 DSL 解析、动作规划、脱敏 UI 投影和 SSE。 |

SNMP OID 库支持 `.txt`、UTF-8 未加密 `.my`、`.mib` 和 `.smi`；解析接口为 `POST /api/v1/snmp/oid-libraries/parse`，确认导入仍使用 `snmp.config.write` 一次性授权。MIB 导入保存模块、语法、单位、状态、访问权限、枚举、索引和采集计划；标量生成 `get[OID.0]`，表列生成 `walk[OID]`，Trap/Notification 和不可访问对象不会自动生成普通轮询项。旧 `oids_json` 与旧 Worker 快照保持兼容，`.xlsx` 及加密/二进制 `.my` 明确拒绝。

节点当前只允许新增 `virtual` 类型。创建和更新虚拟节点时后端强制使用 `255.255.255.255:784` 且关闭中继；数据库仅对这一类型、地址和端口组合允许重复，名称及其他地址组合保持唯一。`physical`、`relay`、`backup` 类型保留给后续能力，当前禁止新增。虚拟节点显示为“未托管”，可被设备引用；备份节点从主资产节点选择器排除，虚拟节点和备份节点不能作为 relay。

录像内容审计打开、翻页、查看、复制和下载分别静默签发并消费一次性票据。每次签发列表票据都会为当前会话与录像登记 15 分钟的入场标记，缓存故障时拒绝授权。审计弹窗包含剪贴板列表、属性与操作流程图占位，视频票据不授予审计权限。
| 插件托管 | `/plugins` | 已完成。进程监督、健康探测、清单元数据与运行时快照聚合（只读端点）。 |
| 审计与安全 | `/system/audit-logs`、`/security` | 已完成。审计日志分页查询、前端安全事件上报。 |
| 系统设置 | `/system/settings`、`/public` | 已完成。面板访问白名单（`system_settings.panel.access.whitelist` 是唯一事实源，保存后由 Base-Connection Gateway 在 WebSocket 升级前经 RDaemon 控制面 `authorize_origin` 换取裁决，控制面不可达即拒绝）、站点定制、LOGO 上传与 Public 回源。 |

审计列表使用 Unix 毫秒时间戳，详情保留事件 UUID。已认证请求在数据库事务内传递稳定用户 ID 与请求标识，业务审计保存用户名快照；缺失来源显示后端服务，无法证明的历史操作人显示“未记录”。头像上传审计与主库头像引用在同一事务提交。控制脚本 IPC 两端使用规范化 JSON 签名，readiness 通过签名健康请求验证执行器和脚本表的读取权限，查询不返回任何租户数据；执行器认证故障返回 503，不触发浏览器会话过期处理。

### 功能边界与存储行为

用户头像通过 `POST /api/v1/user-center/upload-avatar` 上传：前端完整预览原图、方形裁剪并压缩至 ≤1 MiB，后端按文件字节限制 ≤1.2 MiB（1,258,291 字节），仅允许 PNG/JPEG/WebP。multipart 另预留 64 KiB 开销。StorageExecutor 使用共享 `avatar` namespace 和 `avatar-default` 策略，用户隔离由会话、主库对象句柄及受保护 DEK 保证；主库写入失败执行补偿，替换成功后回收旧头像。

StorageExecutor 每 60 秒领取最多 64 个生命周期任务，先写墓碑并撤销 capability，再由持久化 DELETE job 删除本地密文及远端副本。保留期只适用于 `recording/export`，按完成时的策略保存期限快照；历史对象不回填，后续策略变更不影响已完成对象。头像与 LOGO 禁止通用 retention，过期 OPEN 及失败/中止上传使用 REPAIR 回收。墓碑、分块寻址清单和删除任务保留用于审计及重试，物理文件删除失败持续重试。

头像请求在认证前执行有界缓冲，代理同步限制 multipart 总大小。删除请求被 StorageExecutor 接收并提交后才具备持久重试；若头像补偿 IPC 在提交前失败，当前记录 operation ID 供排查，尚无主库持久补偿 outbox。远端副本的网络中断和 SFTP 部分删除恢复需实机验收，SQL 门禁不代替物理删除验收。

`POST /api/v1/snmp/test` 只接受活动快照中的 `deviceId`、已登记普通 GET OID 和 100–5000ms 超时；Executor 校验活动 revision、CredentialLease、设备冷却和全局并发后才调用 worker，调用方不能提交目标地址或凭据。`/snmp/runner-test` 仍只检查 worker 健康和状态。

功能边界：
- `POST /api/v1/my-assets/nodes/{id}/action` 已移除。节点启动、停止和重启未开放；节点的创建、编辑与删除仍使用节点管理接口。设备批量接口仅允许管理员执行 `delete`，其他设备动作返回 400。
- 设备试连已实现。RDaemon 校验试连权限和目标策略，由 Gateway 发起真实协议握手。
- 通知执行面已实现基础投递边界和持久外发件箱编排：`Notification-Executor` 通过 Unix socket、`peer_cred`、HMAC、nonce 和幂等键承接 `email` / `webhook` / `sms`；Webhook/SMS 仅允许配置中的 HTTPS profile，SMTP 强制 STARTTLS。SNMP 只保存投递意图并使用幂等、退避和死信状态，默认模板不启用远端目标。
- Worker 使用受限 YAML 解析器处理 Executor 通过 Unix socket 返回的一次性内存快照；OID profile 同时兼容旧的字符串值和包含 `oid`、`mode`、值类型、预处理和值映射的对象值。解析仍依赖固定缩进和字段长度，加载失败、凭据缺失与容量溢出均显式拒绝。

### 资产与通知的一致性

设备基本资料和 SNMP 配置独立保存。设备列表使用 `page` 与 `pageSize`（默认 50，最多 200），并返回 `data.items`、`data.total`。服务端支持 `keyword`、`location`、`deviceType`、`status` 筛选，删除资产与登记 SNMP 清理任务在主库同一事务提交，执行面按任务重试。节点、凭据通过外键约束设备引用。

通知执行器按调用方和稳定业务键保存持久回执。回执目录由 systemd 管理，只保存摘要、阶段和结果。执行器重启后可返回已完成结果。若外部系统可能已经接收但本地没有确认，任务记录为投递结果未知并进入人工核对；确认前不自动重发。适配器明确拒收的可重试请求继续退避。回执随服务重启保留，操作人员应按待重放任务的保留周期规划磁盘容量。

## 技术栈

后端 `RDaemon/`：

- Rust 2024 edition，`rust-version = 1.97`，包名 `ADMS_RDaemon`，库名 `adms_rdaemon`。
- `axum` 0.8（含 `ws`、`multipart`、`macros`）+ `tower-http`（cors、timeout、trace）。
- `tokio` 1.x 多线程 runtime，worker 数与 blocking 上限可配置。
- `sqlx` 0.8，**仅启用 `postgres` feature**，`runtime-tokio-rustls`。
- `deadpool-redis` 为安全状态和派生读取数据分别维护异步连接池。
- IdentityExecutor 使用 `argon2` 完成密码哈希；RDaemon 使用 `aes-gcm` + `hkdf` 加密设备凭据，并用 `hmac` + `sha2` 生成 token 摘要。
- `tracing` + `tracing-subscriber` 结构化日志。
- Unix-only：`libc` 仅用于对受托管 worker 进程发 SIGTERM。

前端 `Web/` 使用 React、TanStack Router 和 Query；各模块的迁移及验证状态见 `Web/README.md`。

数据库：**PostgreSQL 15**。RDaemon 管理主库，IdentityExecutor、StorageExecutor、SNMP 和 IDCL 分别使用独立 PostgreSQL 数据库。Redis 默认启用，但不作为任何数据的唯一持久副本。

内置执行面目录统一为 `Plugins/{identityExecutor,baseConnection,idclExecutor,notificationExecutor,recordingsManager,snmpWatcher,storageExecutor,ExtraConnection,AnsibleRunner}`。
`recordingsManager` 独立消费 Gateway 的非阻塞 Tap，并从 StorageExecutor 补读带来源序号的权威 raw。
解析状态、审计正文和 H.264/fMP4 视频均加密持久化；浏览器通过标准视频解码播放，导出由后端生成并流式下载。
配置位于 `conf.yml` 顶层 `recordingsManager`，测试机启用 V2，独立框架配置默认关闭；默认全局计算预算为 8，
视频 2 秒分段、6 秒首播预热、10/30 秒前视水位，raw/context 保留 7 天，预览保留 30 天。
这是破坏性升级，不支持旧 raw、Guacamole 浏览器回放或前端编码导出。完整上线结论以 Linux CI 和测试机实际会话验收为准。
录像执行链、对象持久化及恢复见 [运行实现](Plugins/recordingsManager/IMPLEMENTATION.md) 与
[recordingsManager](Plugins/recordingsManager/README.md)。

### 数据库方向说明

后端已从 MySQL **全量迁移**到 PostgreSQL 并深度适配 PG 方言（`$n` 占位符、`ON CONFLICT`、`IDENTITY`、`BOOLEAN`、SQLSTATE 23505 唯一冲突）。今后所有业务按 PostgreSQL 方向开发。

仓库仅保留 PostgreSQL 初始化、种子与迁移脚本；已移除冻结且落后于实现的 MySQL 参考文件，禁止为新部署引入 MySQL 兼容路径。

## 开发环境

推荐版本：

- Rust 1.97+。
- Git 2.42+。
- Node.js 版本须满足 `Web/package.json` 的 `engines.node`；Linux CI 如需安装或更新，选择兼容的官方 LTS。
- pnpm 版本由 `Web/package.json` 的 `packageManager` 指定。
- PostgreSQL 15+。
- Redis 7+（默认启用）。平台目录和站点公开配置按版本预热，租户角色列表、部门树按租户、用户 UUID 和权限版本缓存 15 分钟，空结果保留 20 秒。重建使用 5 秒租约，回填前校验版本，Redis 账户需允许受限前缀内的 GET、SET、EXPIRE、EXISTS、DEL 和 EVAL。
- 设备分页每次先在主库裁剪可见资产，再按租户 UUID、设备 UUID 和布局版本批量读取协议及账号引用，缓存 30 分钟。缺失时批量回源，版本变化时放弃本次读取。编辑校验使用数据库返回的布局原文。
- 登录时 RDaemon 按租户代码取得启用租户 UUID 和代次，IdentityExecutor 的 `query_identity_directory` 在该租户中解析有效凭据主体。未知租户与未知用户同样走限流和等工作量的密码校验。签发会话前再次核对主库账号、平台身份、租户和版本。
- 会话恢复通过 IdentityExecutor 的 `resolve_identity_context` 获取凭据所属租户、主体、版本和会话期限。RDaemon 在同一条查询内核对业务身份和租户代次，平台管理员必须绑定系统租户。
- 租户工作台按主体、目录、权限和公告版本缓存 5 分钟。后台按 UUID 每批选取 16 个启用租户，串行维护各租户首位有效负责人或管理员的部门树、角色和工作台，轮次间隔 26 至 34 秒。数据库无空闲连接、读实例内存达到预算的 85% 或无法获取容量时暂停。平台概况显示当前进程维护成功次数和失败批次。
- Linux 插件构建：`gcc`、`make`、`pkg-config`、`autotools`、`net-snmp` 开发库，以及 guacamole-server 所需系统依赖。

### 工具链基线

前端依赖可以按需升级。将清单和锁文件一起交给 MR 验证，部署通过 `--frozen-lockfile` 复现同一份依赖。CI 在作业目录准备项目声明的包管理器，不要求共享 Runner 保持某个历史 pnpm 版本。

Windows 本机不执行后端/前端测试、Lint、类型检查或构建验证；**guacd、SSH 隧道、插件进程托管、Unix socket IPC 都在 `#[cfg(unix)]` 分支内**，真实行为和全部质量门禁只能由测试机 Linux GitLab 流水线验证。

## 克隆

```bash
git clone --branch main https://192.168.40.210/adms/v1.git ADMS-V1
cd ADMS-V1
git rev-parse --show-object-format
```

应输出 `sha1`。旧远端曾使用 SHA-256 对象格式，当前主仓已转换为 SHA-1。

## 构建与运行

### RDaemon

产物 `RDaemon/target/release/ADMS_RDaemon` 由全量部署流水线生成。本机只用于编辑和静态阅读，禁止执行测试、Lint、构建验证或启动测试服务；所有验证必须提交后由测试机 `192.168.40.60` 上的 GitLab MR/全量部署流水线执行。

运行：

```bash
cd RDaemon
cargo run
```

配置文件按顺序探测 `conf.yml`、`../conf.yml`、`../../conf.yml`，也可显式指定：

```bash
ADMS_CONFIG=/path/to/conf.yml cargo run
```

可用环境变量覆盖：`ADMS_HOST`、`ADMS_PORT`、`ADMS_PROFILE`。

### 前端

前端架构、复用边界、质量门禁与安全约束见 `Web/README.md`。

```bash
corepack enable
cd Web
pnpm install --frozen-lockfile
pnpm run dev
```

提交后由 GitLab 流水线在测试机执行完整检查（lint + typecheck + Vitest + build）；本机禁止以任何命令替代流水线验证。开发端口 `5173`，API 前缀 `/api/v1`。

### 插件

SNMP-Watcher：

```bash
cd Plugins/snmpWatcher/src
make
```

产物 `Plugins/snmpWatcher/bin/snmp-watcher-worker`。

Base-Connection 建议在 Linux 构建，通常由 CI 或远程构建脚本处理：

```bash
cd Plugins/baseConnection
chmod +x configure build-aux/* 2>/dev/null || true
./configure --disable-guacenc --disable-guaclog --disable-kubernetes --without-telnet
make
```

fresh clone 时 automake maintainer-mode 会因时间戳错乱尝试重生成 `aclocal-1.18`。`.gitlab/scripts/compile.sh` 在 `./configure` 前按依赖序 touch `*.m4` → `aclocal.m4` → `configure` / `config.h.in` → `*/Makefile.in` 规避，手工构建遇到同类报错照此处理。

## 配置

`conf.yml` 集中声明部署主机身份、数据库、Redis、后端和各执行面的配置。部署脚本读取 `deployment.web.host`，RDaemon 和执行面各自消费对应的运行配置。

关键约束：

- 三套站点模板的浏览器安全头由 `scripts/security/proxy-policy.py` 维护；修改策略后运行 `python3 scripts/security/proxy-policy.py --write` 更新模板，CI 检查三份生成结果。手工安装的 `HSTS_MAX_AGE_SECONDS` 为 31536000 至 63072000 秒；子域和 preload 仍须显式启用。实际响应另由部署探针验收。
- **TLS 完全交给反向代理**。RDaemon 不加载证书、不生成 HSTS、不做 HTTP→HTTPS 重定向，且强制只监听 loopback（默认 `127.0.0.1:18085`）；非法地址不会降级为 `0.0.0.0`。当前部署合同要求反代与 RDaemon 同机。
- RDaemon 签发、刷新和注销会话时始终为 Cookie 设置 `Secure`。
- `backend.http.uploadBodyLimitBytes` 是**应用允许的绝对上限声明**（≤ 500 MiB），启动时与 `backend.uploads.logo.maxBytes` 做强校验；它本身不直接作为某个路由的 body limit。
- **请求体上限的真实生效链路**：外层 `DefaultBodyLimit` 取 `backend.http.jsonBodyLimitBytes` 作为默认值；内层模块或路由的 `DefaultBodyLimit` **覆盖外层值，不自动取最小值**（auth 64 KiB、assets 512 KiB、iam 128 KiB、remote/storage/system 64 KiB、snmp 512 KiB；**logo 上传 = `backend.uploads.logo.maxBytes`**）。启动校验强制 `0 < logo.maxBytes ≤ uploadBodyLimitBytes ≤ 500 MiB`；后者是配置约束，不是独立的全局请求体限额层。
- **读取与边界**：axum 的 `Json`（经 `Bytes`）与 `Multipart` 都消费 `DefaultBodyLimit`。JSON 限制作用于 JWE 解密后的请求体；密文先由 JWE 中间件的独立读取上限约束。multipart 限额计算整个请求体，包含边界及字段头；服务层另行检查文件大小、MIME 与类型。Nginx 的 `client_max_body_size` 是额外的传输限制，直连后端时仍有上述 extractor 限额。开发与生产使用相同路由规则，实际值来自各环境配置。
- 同源部署保持 `backend.cors.enabled: false`。分域时才开启，并列出精确 HTTPS origin，拒绝 `*`。
- 生产环境启动时 fail-fast 校验：session / op-token / 录像回放 / captcha / credential 各 secret 必须替换为唯一强随机值且相互独立，`session.secure` 与 `httpOnly` 必须为 `true`；IdentityExecutor 的 IPC HMAC 与 Session digest secret 由受控部署独立注入。
- `redis` 管理安全状态，`readRedis` 管理派生读取数据。开发环境可分别启用，缺少后者时读取走数据库。两者均只允许回环地址，同时启用须使用独立端口。
  用户默认首页按可见范围缓存摘要，联系方式按请求补全。RDaemon 主库连接关闭 PostgreSQL JIT，用户分页共用当前请求的部门可见范围并批量计算本页操作权限。租户目录记录最近八次访问时间，24 小时内两次或 7 天内八次访问后安排错峰续热，每租户 8 个分片，每片最多 1000 项。空分页仅缓存 20 秒。读取实例需额外允许 TIME、ZSCORE 和 ZREMRANGEBYRANK。容量达到 75% 时每批最多续热一项热点，达到 85% 时暂停租户预热。平台概览展示进程命中、回源及热点续期次数。
- `/healthz/ready` 的 `read_models` 汇报当前版本的站点、全部租户、启用租户、套餐和功能目录是否全部存在。全量部署通过 HTTPS 等待 `redis` 和 `read_models` 同时就绪。日常运行时读取投影故障允许受控回源。
- 受保护部署由 `.gitlab/scripts/managed_redis.py` 检查 systemd 247+、端口占用及可用内存。专用实例 `adms-security-redis` 使用 16379 和 noeviction，`adms-read-redis` 使用 16380 和 allkeys-lru。按可用内存的 1/24 和 1/12 分配预算，上限分别为 256 和 512 MiB。两实例禁用磁盘持久化，重启会清除内存状态。全量部署重新生成各自的 ACL 凭据，应用仅可操作 `adms:v1:*`。原 6379 保留项目命名空间清理流程。
- 部署时验证两个实例的认证 PING，浏览器作业验证前缀隔离与淘汰策略。回退旧版时停用两个专属服务，恢复旧提交并重新部署。
- 平台管理员在分析页通过 `GET /api/v1/dashboard/overview` 的 `readCache` 字段查看读取实例内存、预算、累计命中与未命中、过期和淘汰、连接池等待数及本次探测耗时。探测限时 80 毫秒。租户、影子会话和代办接口均省略此字段。

### 后台任务

`RDaemon/src/lib.rs` 在 `run()` 中拉起十余个后台任务（插件监督、录像、设备探测、SNMP 采集/告警/升级/通知、凭据对账、无数据对账、IDCL 事件分发、清理与设备清理），周期均由 `backend.tasks` 配置，任一 tick 失败只 warn 不影响进程：

| 任务 | 配置项 | 职责 |
| --- | --- | --- |
| 插件监督 | `pluginHealthIntervalSeconds` | 拉起、探活、指数退避重启受托管 worker；关停时发 SIGTERM。 |
| SNMP 采集 | `snmpCollectIntervalSeconds` | 经 socket 拉 worker 最新样本，去重提交到 SNMP Executor 的 `adms_snmp` 样本/Trap 权威表。 |
| SNMP 告警评估 | `snmpAlertIntervalSeconds` | 由 SNMP Executor 在 `adms_snmp` 内按规则评估样本并完成起/续/消警；RDaemon 只派发动作、写 UI 投影和发布事件。 |
| 动作升级 | `snmpEscalateIntervalSeconds` | 把到点的 `scheduled` 升级动作翻为 `pending`。 |
| SNMP 通知投递 | `snmpEscalateIntervalSeconds` | 领取 SNMP 动作通知外发件箱并调用 NotificationExecutor；退避、租约恢复与死信由 repository 收敛。 |
| 过期清理 | `cleanupIntervalSeconds` | 清主库 op-token、captcha、远程会话与录像回放票据过期行；RDaemon 通过签名 IPC 调用 IdentityExecutor，按认证库自身的保留策略清理会话、远程票据、登录证明、nonce、幂等记录和登录尝试；执行器不可用时记录告警，下个周期重试。 |

### 健康检查

- `/healthz/live`：只判断进程存活。
- `/healthz/ready`：在有界超时内分别探测 PostgreSQL 与（启用时）Redis，依赖不可用返回 503，不回传连接信息。
- `/api/v1/system/health`、`/api/v1/system/runtime`：运行时摘要，只返回连接池数量与 secret 是否已配置，不返回主机、库名、用户名或 secret 内容。

反代应只对配置的监控网段开放 `/healthz/*`。

## 数据库初始化

面向全新初始化，不承诺兼容旧测试数据。以下脚本必须由管理员手工执行，应用程序绝不调用。

```text
scripts/sql/init.postgres.sh                # 幂等建角色/建库/授权，并导入下列脚本与增量迁移
scripts/sql/schema.postgres.sql             # RDaemon 主库基线 35 张表（其余由增量迁移创建）
scripts/sql/seed.iam-catalog.postgres.sql   # 功能/API/映射/设备类型 catalog
scripts/sql/seed.postgres.sql               # bootstrap 管理员与超管授权
scripts/sql/[0-9]*.postgres.sql              # PostgreSQL 增量迁移，仅此前缀后缀被初始化器执行
```

四个数据库使用五组独立的所有者和运行角色。主库的身份域独立授权，详见 [数据库升级与验收](scripts/database/README.md)。

| 数据库 | 无登录 owner | 运行角色 |
|---|---|---|
| `device_manage` | `device_manage_owner` | `AuroraDVM_User` |
| `device_manage` | `adms_auth_owner` | `adms_auth_app` |
| `adms_storage` | `adms_storage_owner` | `adms_storage_app` |
| `adms_snmp` | `adms_snmp_owner` | `adms_snmp_app` |
| `adms_idcl` | `adms_idcl_owner` | `adms_idcl_app` |

初始化器只接受固定的 database/owner/app 映射，密码必须来自 `0600` 且非符号链接的文件。DDL 在 owner 身份下执行，业务表位于 `data`，迁移账本与通用审计、Outbox/Inbox 位于 `audit`，稳定事务函数与批准的只读投影位于 `api`；`PUBLIC` 无数据库、schema 或函数权限，app 不是对象 owner、没有 schema `CREATE`，身份执行器限定为 pg_catalog,identity，其他执行面的默认搜索路径为 `api,data,audit,pg_catalog`。

全量重建时，preflight 在 drain 和清理之前验证受保护的 `ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE`；activate 阶段直接读取该 Job 的 `0600` GitLab File variable，并通过 IdentityExecutor 一次性非终端 stdin 命令建立 `device_manage` 凭据，不在受管部署目录跨 Job 暂存明文。主库播种系统租户及其初始管理员身份；部署读取该管理员的系统租户 UUID，经私有 stdin 的 `tenantId` 字段传给 IdentityExecutor。身份域只接受非空、非零 UUID，登录名在所有租户中唯一。运行期密码变更由身份执行器准备，IAM 与身份凭据在同一个主库事务内生效。未消费的密码材料两分钟后失效，由身份域定时清理。

`device_manage` 是认证状态的唯一权威。开发环境全量重建后，旧 Session、Ticket、nonce 与登录尝试全部失效；业务域不再创建 `main_sessions`、`auth_login_attempts` 或 `connection_tokens`，也不保存 Auth Session 镜像或远程 Ticket 第二摘要。RDaemon 每次验证 IdentityExecutor Session 后仍从主库读取当前 IAM 用户状态和 `authz_version`，Auth 数据不得独立作授权决定。录像回放 capability 使用独立的 `backend.session.playbackTokenSecret` 与 `recording-playback-token` HMAC context；部署期生成随机值并校验它与各执行面 secret 互异，非 `dev` 启动时再校验 RDaemon 的 Session、op-token、回放、captcha 与凭据 secret 全部互异。旧 `connectionTokenSecret` 配置会被拒绝。

运行角色只能通过批准的 `api` 函数或只读投影访问业务数据，所有业务写入必须调用具名、强类型的 `api.*` 事务函数；IdentityExecutor 运行角色没有 `data/audit` 表直读权。**运行角色对业务表只有 SELECT 权限，因此 Rust 写链路不得使用 `SELECT ... FOR UPDATE`（PostgreSQL 要求 UPDATE 权限，会返回 SQLSTATE 42501）；需要串行化检查-写入窗口时，应使用 `pg_advisory_xact_lock` + 普通 SELECT，锁随事务自动释放，见 `RDaemon/src/repository/lock.rs`。** 函数统一使用 `SECURITY DEFINER`，固定 `search_path = pg_catalog,data,audit`，校验标识符、文本长度、数组数量、状态转换与幂等键，并在同一事务写入必要的命令审计。`adms_snmp` 是设备运行快照、Monitor Item、样本、Trap、触发状态、告警和动作派发的唯一运行时权威；主库 `alerts` 中 `source_type='snmp'` 的行仅为脱敏 UI 投影，不参与触发、重复、恢复、静默、去重或通知领取。

四库复用 `audit.outbox_event` 与 `audit.inbox_event`。业务状态和 Outbox 事件必须在同一事务提交；触发器只通过各库固定频道发送 `event_id` 唤醒，不在 `NOTIFY` 中携带 payload。Worker 使用有界 `FOR UPDATE SKIP LOCKED` 租约领取，断线时由周期扫描恢复；消费者以 `(consumer_name,event_id)` 去重。应用可通过 `api.set_audit_context` 注入 `actor_id`、`request_id`、`traceparent` 和 `tracestate`，敏感凭据、Session、Ticket、DEK 与通知正文不得进入审计或 Outbox payload。

`RDaemon/src/event_contract.rs` 是 Outbox 行与受限 IPC 之间的唯一版本化事件信封合同。当前 `schema_version=1`，不可变字段固定为 `event_id`、`operation_id`、`event_type`、aggregate、W3C Trace Context、payload 与 `created_at_ms`；投递元数据固定为状态、attempt、available time、lease、published time 和 error code。解码拒绝未知字段、未知版本、零值 Trace ID/Parent ID、非对象或超过 256 KiB 的 payload，以及包含凭据类键名的嵌套 payload。持久消费与恢复以 `RDaemon/src/service/outbox_worker.rs` 和各业务的提交决议为准。

主库初始化示例：

```bash
ADMS_DB_PASSWORD_FILE='/run/secrets/device-manage-db-password' \
  bash scripts/sql/init.postgres.sh
```

需要在 PostgreSQL 主机上以能 `sudo` 到 `postgres` 的用户执行；角色凭据必须与 `conf.yml` 的 `database.postgres` 一致。

`seed.iam-catalog.postgres.sql` 重建功能、API、功能/API 映射与设备类型 catalog；`seed.postgres.sql` 只创建 bootstrap 管理员的 IAM 身份并把完整 catalog 授予 `role-super-admin`，不保存密码或密码 hash。后者用 `INSERT ... SELECT FROM iam_feature_catalog / iam_api_catalog` 批量授权，依赖前者先建好 catalog，故脚本按此依赖顺序导入（`SEED_FILES` 数组，顺序颠倒会导致超管零授权）。全量部署必须通过受保护的 `ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE` GitLab File variable 提供初始密码；preflight 校验文件类型、权限和密码策略，部署阶段再通过 IdentityExecutor 的一次性 stdin 命令建立凭据，不把明文或 hash 写入主库、Release 或共享目录。

脚本会按文件名排序执行 `scripts/sql/` 下名称匹配 **`[0-9]*.postgres.sql`**（注意是数字开头 + `.postgres.sql` 后缀，`init.postgres.sh` 中唯一的日期化迁移 glob）且尚未登记的 PostgreSQL 迁移，并把已执行文件记入 `audit.schema_migrations` 账本。**仓库中另有 7 个日期化脚本不匹配该 glob，因此不会被自动执行**——它们并非全是旧 MySQL 方言：实测其中 2 个是 MySQL 方言、5 个是 PostgreSQL 方言（表已迁出主库或列已并入 `schema.postgres.sql` 基线）。每个文件为何执行/不执行、以及为何不得放宽该 glob，见 [`scripts/sql/MIGRATIONS.md`](scripts/sql/MIGRATIONS.md)，并以该清单为单一事实源；不得把不执行的文件改名伪装成会执行的迁移。若检测到旧 `public` 业务表会 fail-closed，必须按全量部署合同删除并重建五个 ADMS 应用数据库；不提供旧结构原地兼容路径。新增 PostgreSQL 迁移无需改动该脚本，但**必须**在 `MIGRATIONS.md` 登记一行（`verify:ci` 会断言）。

生成新的 Argon2id PHC 密码 hash：

```bash
cd scripts/security/password-hash
cargo run -- "NewStrongPassword"
```

## 安全模型

### 访问边界

`/api/v1/**` 统一经授权中间件，分三级：Public 不访问数据库；Authenticated 要求有效主 session；Permission 额外要求 `iam_role_effective_api_grants` 中存在角色 API 授权。**默认 fail-closed**，未登记到 catalog 的已匹配路由返回 403。

API 权限 code 形如 `GET:/api/v1/usage/user-groups/tree`，绑定默认前缀 `/api/v1`。修改 `app.apiPrefix` 必须同步 `scripts/sql/seed.iam-catalog.postgres.sql` 与 RDaemon catalog 常量，契约测试会拦住不一致。

`bootstrap_admin` 可临时旁路 Permission 授权，但每次旁路都写审计；审计写入失败该请求即失败，避免静默越权。

### Token 体系

- **主 Session**：HttpOnly cookie，IdentityExecutor 在 `device_manage` 中保存 HMAC 摘要。双层过期模型 `expires_at = min(now + idleTimeout, created_at + mainSessionTtl)`，滑动续期关闭时退化为绝对上限。RDaemon 验证 Session 后复核快照与主库当前 `iam_users.authz_version`，权限变更后旧 Session 失效。心跳不重写快照，避免静默掩盖权限变更。
- **op-token**：高危写操作二次授权。绑定当前主 session 与 scope，HMAC 存储，原始值只返回一次，校验成功后原子删除，默认 single-use。
- **远程 Ticket**：IdentityExecutor 签发并持久化的一次性凭票，绑定 principal、主 Session、远程 Session、设备、协议与 `authz_version`；WS 握手时由 RDaemon 校验主会话和远程会话，Gateway 以独立的 systemd LoadCredential 签名请求 IdentityExecutor 原子消费。认证库只保存一次性回执摘要，RDaemon 在 10 秒内核销并复核当前 IAM。部署预检生成 `/etc/adms/gateway/auth.hmac`，与认证执行器配置一起轮换。公开响应中的 `connectionToken` 只是兼容现有客户端的 Ticket 传输字段，业务 Schema 不保存第二摘要或 nonce 状态。
- **录像回放 capability**：RDaemon 使用独立 `backend.session.playbackTokenSecret` 签发短期 HMAC token，只授权指定录像回放，不承担远程连接 Ticket 或登录 Session 职责。

### 数据保护

- 设备凭据密码与私钥经 AES-256-GCM 加密落库，密钥由 `backend.security.credentialSecret` 经 HKDF-SHA256 派生。读取列表不 SELECT 密文列；SNMP v3 口令读时一律返回空串，不回显。
- 更新语义统一：secret 字段缺省=不动、空串=清空、有值=重新加密。
- SNMP 设备 community 与 v3 口令只由 Executor 加密托管；Worker reload 时经受限 Unix socket 获取一次性内存快照，解析后清零传输缓冲区，不再把明文凭据写入共享或运行时文件。
- SSH 走**严格预录入 host-key pinning**：管理员必须预先录入设备 SHA-256 指纹，未录入或不匹配直接拒绝握手，fail-closed。
- 邀请码明文只存 HMAC，创建时返回一次。
- 邀请码必须至少绑定一个可分配角色；历史上缺少角色绑定的授权码在注册时会被拒绝，不会创建无权限用户。
- 登录失败限流持久化到数据库，重启后仍保留锁定窗口，失败计数以单事务 + 行锁收敛竞态。`check-username` 探测复用同一限流维度。
- 数据库、Redis 与配置内部错误统一返回通用 500；错误层只记录分类与状态码，不记录可能含业务值的原始驱动错误。
- 告警记录通过参数化 `strpos` 搜索，`%`、`_` 按普通字符匹配。

### 待决项

- `[PENDING]` 是否把鉴权拆为独立进程。拆分前需要补齐 IPC 协议、mTLS 或等效进程间认证、进程监管、故障降级与部署拓扑。
- 应用层请求体加密默认启用：`POST/PUT/PATCH/DELETE` 的 JSON 请求体必须为 `application/jose`（ECDH-ES + A256GCM）；仅 multipart 上传与 `POST /api/v1/security/audit`（`sendBeacon`）两条通道豁免，后者仍需会话、字段白名单与限速。`backend.jwe.enabled=false` 会拒绝启动。
- `[PENDING]` Redis Cluster、Sentinel、远程 TLS 与分布式锁。每个后续业务必须明确 Redis 故障时 fail-open 还是 fail-closed；安全状态与一次性 token 默认不得静默 fail-open。

## 执行面耦合架构

**主体对外只暴露一个端口**，各执行面都用 Unix socket 做内部 IPC，RDaemon 作为控制面客户端连接。新增执行面不因此获得插件生态的加载、权限或生命周期能力，也不新增对外端口。

### 执行面与 IPC

下列均为随系统独立部署、独立运行身份托管的执行面；它们不是未来插件生态的插件，也不采用
插件生态的加载、权限或生命周期模型。

| 执行面 | IPC | 主体侧适配 |
| --- | --- | --- |
| SNMP-Watcher | AF_UNIX 上的极小 HTTP，默认 `/run/devicemanage/snmp-watcher/worker.sock` | `plugin/socket.rs` + `plugin/snmp_worker.rs`。worker 端点仅 health、status、samples/latest、reload、poll-now。 |
| Base-Connection | 浏览器入口 `/run/devicemanage/gateway/gateway.sock` + Gateway 生命周期控制 socket `/run/devicemanage/gateway/control.sock` + RDaemon 控制 socket `/run/devicemanage/rdaemon/gateway-control.sock` + guacd socket `/run/devicemanage/guacd/guacd.sock` | 反向代理通过 `adms-gateway-web` 组直连 Gateway Unix socket；RDaemon 只接受固定 `adms-gateway` UID，并核销绑定主会话 Cookie 的一次性回执，还在 WebSocket 升级前以 `authorize_origin` 动作裁决 `system_settings` 中的面板访问白名单（控制面不可达、超时或响应异常一律拒绝）；Gateway 不监听 TCP，再经专用组连接 guacd。进程内用不可变 Release 名称和进程 UUID 标识实例，并用同一原子状态维护 `RUNNING/DRAINING/DRAINED` 与活跃 WebSocket 数。生命周期控制 socket 只接受 `SO_PEERCRED uid=0`，请求必须是版本 1、UUID `request_id` 和 `status`/`begin_drain`；排空后新准入返回带有界 `Retry-After` 的 JSON 503，既有会话的 RAII lease 在任何退出路径准确归还计数。全量部署 preflight 在停止服务、清理 Release、重建数据库或清理 Redis 前先请求 300 秒排空，超时或身份变化即失败并终止破坏性操作。 |
| StorageExecutor | AF_UNIX JSON 控制 socket `/run/devicemanage/storage-executor/control.sock` + 独立 `adms_storage` | `adms-storage` 仅处理 capability 所允许的 AES-256-GCM 分块与对象索引；DEK 只在内存短暂驻留，RDaemon 不直连该数据库。 |

### StorageExecutor Unix IPC（P1）

`adms-rdaemon` 与 `adms-recordings` 经内核 peer credentials 和各自 HMAC 访问存储控制面。Gateway 不再持有存储凭据或直连存储 socket：它通过单一下游将来源交给 recordingsManager，后者统一持久化 raw 与生成派生对象。普通管理调用为有界单行 JSON，raw 写入采用已认证的持久二进制连接和提交后 ACK，详见 [录像入口 V3](Plugins/recordingsManager/INGEST-V3.md)。

| 动作 | 请求字段 | 成功响应 | 生命周期限制 |
| --- | --- | --- | --- |
| `start` | `operation_id`（UUID）、`namespace`、32 字节 `dek_base64`、正整数 `max_bytes` | 一次性 `capability` | 创建 `OPEN` 操作；capability 仅保存 SHA-256，TTL 最长 1 小时，DEK 仅驻留进程内存。 |
| `append` | `capability`、从 0 开始连续的 `sequence`、`data_base64` | `acceptedBytes` | 单块不超过配置的 `maxChunkBytes`，累计明文不得超过 `max_bytes`；每块立刻 AES-256-GCM 加密，`operation_id:sequence` 进入 AAD。 |
| `finish` | `capability`、`COMPLETED` / `FAILED` / `ABORTED` | `ok` | 仅 `OPEN` 且未过期的操作可结束；结束后立即删除内存 DEK。 |
| `grant_read` | `operation_id`（UUID）、32 字节 `dek_base64` | 只读 `capability` 与 `chunkCount` | 仅 RDaemon 可调用；对象必须已完成，DEK 只写入内存并生成短期只读 capability。 |
| `open_read` | `capability`、`sequence` | 解密后的 `plaintextChunkBase64` 与 `chunkCount` | recordingsManager 只读取获授权的录像来源，RDaemon 读取获授权的站点资源或派生对象；StorageExecutor 先校验 namespace、TTL、序号和密文摘要，再在内存解密。 |
| `delete` | `operation_id`（UUID） | `ok` | 仅 RDaemon 可删除 `site_logo`；按 operation id 写入墓碑并取消复制任务，重复调用幂等。 |

失败响应统一为 `{"ok":false,"error":"<稳定错误码>"}`，不返回文件路径、数据库详情、DEK 或堆栈。全量部署为开发阶段全新初始化：每次重建 `adms_storage` 时生成一次性数据库口令，经受限临时文件渲染到仅 `adms-storage` 可读的执行面配置，随后删除临时文件；源码和 `conf.yml` 不包含该口令。

配置下发链路：RDaemon 通过受限 Unix IPC 提交不含凭据的版本化 JSON 快照；SNMP Executor 校验候选并保存到 `adms_snmp`，worker reload 时通过同一 socket 获取一次性内存快照。每个目标的 `authorityItems` 包含启用的 Poll 与 Trap Item，worker 的 `items` 只包含可轮询项，因此 Trap-only 设备仍进入权威快照但不会被错误轮询。Executor 只在响应内存中解密并补齐每设备 community 和 SNMPv3 passphrase，worker 解析完成后清零传输缓冲区；运行时不再读取或生成共享 YAML 文件。reload 不可达时仅保留候选，活动 revision 不变。

进程托管由 `plugin/host.rs` 的 `PluginHost` trait 抽象，控制面按 worker 能力分化：SNMP-Watcher 用 socket 上的健康端点探活；guacd 没有控制端点，探活方式是能否连上 socket。生命周期状态机为 `Stopped` / `Starting` / `Running` / `Down` / `Failed`，失败按指数退避（1s 起、×2、上限 60s）重启，连续 5 次进 `Failed` 终态停止重试防抖动。

插件运行状态由监督器的生命周期日志和服务就绪探针检查；不提供插件列表或管理端点。

**插件进程管理、socket IPC 与 guacd 全部在 Linux 环境运行**；Windows 不承担远程连接的数据面验证。

## CI / CD


### MR 校验关（阻断门）

MR 流水线只跑 `verify` 阶段（部署与发版作业的规则限定在 protected 默认分支），全部为硬阻断：

- `verify:workspace-repair`：清理单 Runner 上的残留工作区。
- `verify:ci` + `verify:contracts:{ci,idcl,permissions,deployment}`：静态契约断言（catalog↔路由登记、seed↔catalog 一致性、op-token 口径、发布/部署规则守卫、迁移清单完整性、部署脚本与 systemd 契约等）。
- `verify:rdaemon`：`cargo fmt --check` + `cargo clippy --all-targets --locked -- -D warnings` + `cargo test --locked`。
- `verify:frontend`：`pnpm run fmt:check`、`pnpm run lint`、`pnpm run typecheck`、`pnpm run test`、`pnpm run build`，随后检查发布包与 HTTPS 响应。
- `verify:tenant-boundaries`：临时 PostgreSQL 集群上的租户边界与 IAM 行级安全测试。
- `verify:browser`：隔离环境内启动四个数据库、Redis 与后端，运行 Playwright 业务流程。
- `verify:plugins`：编译全部执行面，运行存储生命周期、SQL、RDP、录像与插件合同测试。
- `verify:toolchain-bootstrap`：按改动文件条件触发的工具链从零引导验证。

这道关的价值在于抓 Windows 本机抓不到的问题：`#[cfg(unix)]` 分支的 API 不匹配在本地只会编译桩，只有 Linux Runner 能暴露。**禁止本地执行等价测试；提交后由测试机流水线作为唯一验证来源。**

GitLab 实例注入的 4 个安全扫描 job（semgrep/sast/secret/dependency）需要带专用标签的 Docker/Kubernetes runner，在当前 Shell executor 上恒失败但全部 `allow_failure`，不阻断合并，也不能在项目 YAML 里绕过。

### 部署与发版

部署与发版 job 都额外要求 `$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH`，即**只能在 `main` 上手动触发**；在功能分支上触发流水线会得到零 job 空跑。

运行时经 GitLab Pipeline Inputs 选择 `workflow`：

- `deploy:full` 从 TLS 预检、排空、清理四个数据库与 Redis、重新构建，到激活和冒烟验收，始终持有 `adms-testing-target`。开发阶段全量重建会删除旧数据。
- `自动发版`：只读取 `/opt/build/current` 指向的已部署源码与编译成果，不重新编译。发布 `SourceCode.zip`、`Fronted.zip`、`Plugins.zip`、`RDaemon.zip` 与 `SHA256SUMS`，并经 GitLab API 创建 Tag 与 Release。

版本格式：

```text
V<主版本>.<副版本>.<修订版本>.<YYYYMMDD>_<base|alpha|beta|RC|release>
```

`version_bump` 决定数字版本递增策略，日期固定取 Asia/Shanghai 的发版日期，只有 `release_channel=正式版 Release` 会在说明中标记为稳定。输入经 GitLab 类型/选项/正则校验、跨字段契约校验与运行时二次校验；导出的旧 `ADMS_*` / `RELEASE_*` 变量会被拒绝。

### 开发阶段全新部署与失败处置

`deploy-activate` 安装 `.gitlab/systemd/` 下当前部署合同列出的服务模板（包含 `adms-idcl-executor` 与 `adms-snmp-audit-relay`），启动服务并做健康检查；该列表与 `.gitlab/scripts/deploy.sh` 的 `UNITS` 数组逐项一致（`verify:ci` 会断言两者集合相同）。Release 内不允许符号链接或特殊文件，所有节点在封存后由 root 拥有、仅 `adms-release-read` 可读取；`release-files.sha256` 列出每个文件，`activation-manifest.env` 绑定制品版本、提交、流水线、创建时间、文件数、清单摘要和固定 unit 激活策略。运行时与 Web 服务器只经过单一 `current` 链接读取 Release，不再逐个切换 `web`、`daemon`、`Plugins`、`source` 或 `scripts` 兼容链接。Gateway 仅开放 `/run/devicemanage/gateway/gateway.sock`，反向代理和部署健康检查都直连该 Unix socket，不再保留 `127.0.0.1:18086`；失败时不会恢复已删除的旧部署、数据库或 Redis 数据，服务保持停止；失败 release 仅供流水线诊断。重试必须再次执行完整的全量部署。

全量部署每次从当前提交重新生成 `/opt/build/shared/conf.yml`，不保留旧应用配置。`shared/tls` 属于外部基础设施凭据，继续保留；项目根目录 `Certs/` 测试 CA 不由代码仓清理脚本删除。

### Web 服务自动配置

`.gitlab/scripts/webserver.sh` 在后端就绪后配置同机 Nginx，开放 `https://<host>/`。反向代理将 `/api/v1` 和 `/healthz` 送至回环 RDaemon，将 `/ws/connection` 通过 Unix socket 交给 Gateway。部署会校验代理配置，并通过 HTTPS 验收 SPA、静态资源缓存、头像接口和 WebSocket 身份验证。

测试机以 `deployment.web.host` 指定 TLS 身份。全量部署在停服和清库前用部署主机的系统 CA 验证 `shared/tls/server.crt`（叶证书在前，随后附中间证书），并检查用途、有效期和主机身份，并核对 `shared/tls/server.key` 与证书匹配。部署前要求已安装支持 auth_request 的 Nginx。部署时停止 Apache 并取消其自启动，保留站点配置供回退。面板 IP 仅接受本机、deployment.web.host 所绑定网卡的实际网段和白名单中的来源 IP 或 CIDR。域名按登记的协议和端口匹配，支持显式通配子域。入口拒绝使用 Nginx 444 断连。私有 CA 通过组织受管渠道分别配置到部署主机和用户浏览器；随站点提供的证书不能为自身建立信任。入口验收要求用户侧无证书豁免即可访问 443，且服务端 80 无 TCP 监听。

测试机更新 Web 配置时先停用所选代理，语法校验成功后再启动。启动或 HTTPS 验收失败时，流水线停止该代理并向 systemd 确认停机状态，供后续全量部署重试。

`scripts/nginx/install-config.sh` 负责手工部署。安装器写入前检查现有配置和其他已启用站点；共享 Nginx 已配置 HTTP 80 时，管理员需按站点部署或选用独立代理。配置或验收失败时只撤销 ADMS 启用链接。显式使用 `--reload` 时，撤销后的配置通过 `nginx -T` 和 80 监听检查才会重载。完整实例见 Wiki 的 `Nginx-Deployment` 页。

完整前置条件、Inputs、防呆规则与失败矩阵见 `.gitlab/README.md`。

## 分支与协作

- `main`：Rust RDaemon 重构主线，唯一可部署分支。
- `JavaDaemon.Obsolete`：旧 Java Daemon 分支，因后端切换到 Rust 停止维护。
- `NoGuacamole.Obsolete`：早期无 Guacamole 空壳版本，版本过旧且存在重大缺陷，停止维护。

协作约定：代码走功能分支 + MR，**禁止直推 `main`**；文档改动进 Wiki 仓。提交信息遵循 Conventional Commits，`<type>[scope]: <中文简述>`，正文说明变更摘要、删除的功能与新增功能，破坏性变更在页脚标注 `BREAKING CHANGE:`。详见 `CONTRIBUTING.md`。

## 二次开发

1. 从 `main` 拉取最新代码，基于 `main` 创建功能分支。
2. 编码前先读 Wiki 对应模块文档；编码后同步更新文档与注释。
3. 后端新增写接口时**复刻既有写链路模板**：校验 DTO（拒绝未知字段 + 归一化）→ 消费 op-token → 开事务 → 事务级 advisory lock 串行化并检查内置保护标记（运行角色只有 SELECT，禁止 `FOR UPDATE`）→ 写库 → 事务内写脱敏审计 → 提交。唯一冲突映射为 409。
4. 新增端点必须同步三处并保持一致，否则契约测试失败：RDaemon `api_catalog.rs`、`seed.iam-catalog.postgres.sql`（catalog 行 + 功能/API 映射）、前端权限码。静态路由必须注册在 `/{id}` 之类通配路由**之前**，`find_endpoint` 取首个匹配且对顺序敏感。
5. API 变更必须同步 `Web/src/pages/**/apis/` 下的调用与类型。
6. 数据库变更同步 `scripts/sql/schema.postgres.sql`，并在 `scripts/sql/` 下新增日期化迁移脚本供已有实例升级。
7. 内建执行面协议变更必须同步 `Plugins/*/plugin.json`、执行面 IPC 客户端、RDaemon 适配层和 Linux 流水线合同；字段名逐一对照执行面解析代码，不为未来插件生态增加兼容层。
8. 改配置项时静态追踪它的完整消费链路：写进配置文件但没有被运行时读取，等于没做。

## 生产部署检查清单

仓库仍包含开发默认配置与证书样例。上线前必须替换或配置：

- PostgreSQL 用户名与密码。
- 通过受保护的 `ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE` GitLab File variable 注入 bootstrap 管理员初始密码；全量部署后立即修改管理员密码并轮换该变量。
- RDaemon 的 `session`、`op-token`、录像回放、`captcha`、`credential` secret，以及 IdentityExecutor 的 IPC HMAC 和 Session digest secret，均须使用独立强随机值（≥32 字节），否则 preflight 或启动 fail-fast。StorageExecutor（RDaemon/recordingsManager 两侧）与 SNMP-Executor 的三个 IPC 签名密钥同样要求独立强随机值，但由全量部署期自动生成，无需预置为 CI/CD 变量。
- 反向代理的 TLS 证书与私钥、HSTS、`/healthz` 监控网段、面板 IP 白名单或 mTLS、限流策略。
- 分域部署时的 CORS allowed origins 与 CSP connect origin；同源部署保持 CORS 关闭。
- 远程连接与 SNMP 插件的监听策略、socket 路径与运行目录权限。
- 每台受管 SSH 设备的 host-key 指纹（未录入即无法连接，这是设计如此）。

不要把生产私钥、生产数据库密码或真实设备凭据提交到仓库。

## 认证依赖与故障定位

`/healthz/ready` 同时检查 PostgreSQL、启用的 Redis 和 IdentityExecutor 签名 IPC，必需依赖失败返回 503；响应新增 `identity_executor` 状态。业务凭据错误保持 401，执行器连接、协议或调用身份拒绝使用 503，外部响应不暴露执行面细节。HTTP 日志 span 中的 request ID 与执行器 `ipc_request_id`、`action`、稳定原因码共同定位故障。

### 远程连接目标策略

试连 IPC 使用专用 `adms-gateway-test-client` 组，目录模式为 `2770`，新建 `0660` socket
继承该组；Gateway 仍校验调用者为 RDaemon UID。部署 smoke 必须以 `adms-rdaemon` 身份
检查目录与 socket 权限并交换完整报文，无效协议探针不访问目标设备。仅检查服务启动或其它
执行面 socket 不能证明设备测试连接可用。权限或协议探针失败时部署保持失败。

系统设置 → 网络设置提供允许网段、拒绝网段。策略保存在现有 `system_settings` 的
`remote.connection.target_policy` 键；保存沿用 `system.settings.write` op-token，写入与审计同事务。
新建正式会话与试连每次读取当前策略，拒绝优先；允许列表仅开放指定私网，清空后拒绝所有私网。
回环、链路本地、组播、云元数据和危险保留地址不可放行。DNS 全部解析结果校验后固定 IP 下发，
解析限时 5 秒，每用户同时仅一个试连。新会话使用已校验的 IP 建连；已建立的会话不会被中断。

`plugins.baseConnection.testTargetAllowCidrs` 是尚未保存设置时的默认值，本仓测试配置为
`192.168.40.0/24`；生产部署应设为实际受管网段或空列表。数据库故障不回退配置放行。
接口 `GET/POST /api/v1/system/settings/connection-target-policy` 均需 API grant，POST 额外消费二次授权。
回滚页面/API 代码不会删除持久设置；通过设置页恢复原列表即可恢复测试连接策略。

SSH 主机公钥位于设备表单底部“高级连接参数”。留空时在保存或测试前调用
`POST /api/v1/my-assets/devices/ssh-host-key`，服务端受目标策略约束调用 `/usr/bin/ssh-keyscan`，
限时 5 秒、最多读取 16 KiB，不发送登录凭据。前端展示 SHA-256 指纹并要求确认，取消不保存。
已保存的公钥不会自动更新，后续握手继续严格校验；发现的指纹应经可信渠道核对。
运行主机需预装 OpenSSH client，部署预检检查固定工具路径；不自动安装软件。

### 录像回放与录制收尾

审计日志的录像标签支持录制时间范围及用户、协议、设备联合查询（服务端筛选后最多返回 200 条）。查看与导出均先执行当前会话、权限及录像归属的静默授权，再打开固定 4:3 回放窗口；实时连接仍使用原有交互授权。画面等比适配窗口，不随源分辨率调整弹窗。

固定依赖 guacamole-common-js 1.5.0 存在 Blob 分支未初始化 recordingBlob 的缺陷，Vite 的 recording-blob-compat 插件进行精确源码替换，并由真实 SessionRecording 加载/定位测试覆盖；依赖结构变化会使构建失败，升级时必须重新审查兼容补丁。字符索引适配仍用于中文和代理对。

Gateway 实时循环只转发和投递有界 Bytes，独立 writer 每秒刷新来源到 recordingsManager。manager 使用持久二进制连接写入 StorageExecutor 并续租有效写能力，续租不改变保留期限。入口默认单会话 5 MiB、全局 64 MiB、1024 个包，短时队列或预算满等待空间，持续 5 秒超时、入口失联或持久 ACK 失败才结束远控，不静默漏录。两个方向分别保留至多一个待入队包，单方向背压不停止另一方向轮询；不增加无界队列。Tap 缓存及派生通知可降级到已持久 raw 补读。正常收尾等待队列排空及存储封存；详情与超时、预算、回退边界见录像入口 V3 文档。

录像入口必须显式设置 `tap.sock` 为 `adms-recordings:adms-recordings-client`、`0660`；父目录的 `0750` 组归属不会让 socket 自动继承客户端组。manager 在绑定前检查目录身份和权限，再设置 socket 组。部署 smoke 使用真实 `adms-gateway` 身份连接并核验 manager peer，禁止用 root 或单独的 manager readiness 代替此检查。无头字节探针 EOF 不计为握手失败，截断头、正文与超时仍严格拒绝。入口失败只记录会话、稳定原因码、预算用量及 IO 类别，不输出凭据或录像正文。控制面拒绝另记录固定 action 与 error_kind，不据此直接推断为断连级联。

`recordingsManager.policy.ingestSessionBytes/ingestGlobalBytes/ingestQueuePackets/ingestBackpressureMs` 分别控制权威入口字节、全局字节、包数与等待上限；Rust 与 Gateway 边界均严格校验，RDaemon 核销回执时仅下发这些非敏感值。配置修改后需成套重启；全局预算不允许在同一 Gateway 进程内混用。`tapSessionBytes/tapGlobalBytes` 仍只控制 manager 可降级缓存。字节预算覆盖队列、当前消费包与 128 KiB raw 组帧缓冲；两方向已读取的待入队来源最多另占 1 MiB 与 8 KiB，WebSocket/内核缓冲和任务元数据另计，不能将此预算等同整个进程 RSS。

首次 `TapProgress(0,0)` 是合法连接屏障，不读取不存在的 raw chunk；只有非零水位才验证 StorageExecutor 已提交块。无效身份、混合零值、错误代次、游标倒退、终结或已删除来源仍拒绝，并以 `TAP_RECORDING_NOT_ACTIVE/TAP_WATERMARK_MISMATCH/TAP_CURSOR_REJECTED` 区分失败阶段。Gateway 等待 `mark_active` 完成后才建立录像入口，不能把首报一律视为失败。部署新增 `/proc/<MainPID>/exe` 路径与 inode 门禁，逐一确认 RDaemon、Gateway、recordingsManager 和 StorageExecutor 真正运行本次不可变 Release；旧进程、已删除映像和探测中途重启均阻断激活成功。

回放仍保留单次最多前 60 分钟、64 MiB 和下载超时的安全边界；MP4 为浏览器画布实时编码，无音轨，需浏览器支持 MP4 并保持页面可见，不能保证后台标签页完成导出。
# 设备可达性与录像渲染

设备状态统一为蓝色正常、红色错误、黄色告警、灰色未知。创建后未检查、观测超过 180 秒
或对应协议被管理员关闭时显示未知；列表返回 `statusSource`、`statusReason` 和 `statusCheckedAt`。
SNMP 成功优先，SNMP 失败但备选端口可达时显示告警，不再把创建时的离线默认值当作实时状态。

系统设置 → 网络设置提供 TCP 连接、HTTP(S) HEAD、ARP、UDP 和 TCP SYN 总开关；设备高级参数选择协议及 HTTP/UDP 端口。
管理员禁用项在设备表单关闭并锁定，保存与后台执行也强制取策略交集。TCP 使用设备连接端口，
成功为正常、端口拒绝为告警、超时为不可达；HTTP 任意有效响应证明可达，5xx 为告警。
HTTPS 使用标准证书校验；证书/传输错误显示未知。HTTP 不跟随重定向、不取正文、不使用环境代理。
ARP 仅适用于直连 IPv4 网段；UDP 收到响应或匹配的 ICMP 端口拒绝才确认设备有响应；TCP SYN 严格核对四元组和 ACK。静默结果为未知。原始探测由独立 `adms-device-probe.service` 执行，仅授予 CAP_NET_RAW，固定四并发和 64 MiB 内存，不扩大 Gateway 权限。

后台每 15 秒调度至多 64 个任务，4 并发，每设备最长 12 秒，通常至少间隔 60 秒重新检查。
只探测登记设备，不扫描网段；复用连接目标允许/拒绝策略，DNS 后固定 IP，再由 Gateway 的受限
Unix IPC 执行。没有允许对应私网时结果为未知；管理员需按实际网段配置策略。
设备编辑使旧观测失效，数据库使用版本比较避免在途旧任务覆盖新配置。

录像 renderer 严格接受 Guacamole 服务端 `sync(timestamp, frames)`，时间戳为非负 64 位有符号
范围整数、帧数为非负 `int` 范围整数，拒绝缺失、多余、负数及溢出参数。

`mouse` 的第四参数同样接受非负 int64 毫秒时间戳。连接失败未产生可绘制同步帧或不足一秒的录像不进入回放列表。播放器由服务器生成视频，弹窗内自适应高度，导出按钮位于状态行右侧。

录像绘制器对像素分配、图像流和图层关系实行有界检查：单幅像素最多 64 MiB，图层/帧副本/光标缓冲区分配峰值合计最多 192 MiB，单图像流最多 16 MiB、流缓存合计最多 32 MiB。动态尺寸超过预算、非法 Base64、损坏图像、Cairo 分配失败或图层成环均以稳定 `RENDERER_*` 原因终止媒体任务，不影响实时连接和原始录像。JPEG 解码器在初始化前安装错误恢复；继续限制 512 MiB 地址空间并禁用 core，普通日志不记录录像内容。
启动 readiness 的媒体探针包含合成 JPEG 的真实解码、绘制和 fMP4 编码；空画布探针不能证明图像解码器可用。探针失败也记录受限原因码和退出状态。

主页面和远程控制画布水印分别由系统设置管理，共用站点和用户信息。设备最后在线按浏览器本地时区显示年月日时分秒。SNMP 监控配置变更沿执行面与 relay 传播真实操作人，系统事件显式标记 `actorType=system` 并显示 `System`，不将身份缺失记录冒充系统操作。

设备管理中的分组独立于节点：设备必须选择一个分组（默认 `DEFAULT`），节点可不选。系统管理中的本地物理节点只允许修改位置。其他物理或备份节点现阶段只登记，不执行网络握手、跳板转发或复制。

设备管理中的“平台管理”维护可复用的设备预设；内置 Windows（RDP）和 Linux（SSH）。添加设备时选择平台可带入连接协议及端口、账户模板、分组、负责人、监控和探测设置，再按设备微调。连接选型决定实际使用的协议，SSH 主机密钥按目标单独确认。更改平台不会批量覆盖已保存设备。

### 全局布局与事件 Playbook

管理员在「系统设置」保存全局布局。固定页头始终开启。灰色模式支持北京时间的 `DD`、`MM-DD`、`YYYY-MM-DD`；不在当月日历中的日期跳过。旧客户端不提交布局时保留原设置。

脚本管理支持 IDCL 和 Ansible **事件** Playbook。选择 Ansible 可插入模板，用 `main` 试运行或绑定系统事件。单个 play 固定 `localhost`、`gather_facts: false`，支持 `ansible.builtin.debug`、`fail`（静态 `msg`）、`assert`，`when` 和 `assert.that` 可判断 `event.字段 is defined`。执行器重建允许的任务，不把未经检查的 YAML、事件原文、inventory 或控制端凭据交给 Ansible。事件剧本禁用 YAML 锚点和别名（不接受 `&` 和 `*`）。不支持远程主机、shell、外部集合、角色和 Jinja lookup。默认 384 MiB，最低 192 MiB；超时终止该次进程组。运行结果进入原脚本审计。仓库随 `Plugins/AnsibleRunner/vendor` 提供 PyPI 的 ansible-core 2.19.15 和完整依赖（Linux x86_64 / CPython 3.11）。每个 wheel 固定 SHA-256 并保留其原始许可证。验证和部署离线解包，不安装系统服务；停服前执行正反断言，发布后再以脚本服务账户从实际 Release 执行。

### 单机网络边界与现场依赖

- 自动 Apache/Nginx 的 `/healthz` 只接受回环探针，监控可走本机代理；手工 Nginx 模板支持显式监控网段。代理重写转发地址；静态文件同样应用安全响应头。证书到期/身份检查和关闭 HTTP 由既有部署验收执行。
- 正式连接和试连均校验目标并固定解析结果；放行的私网和业务公网范围应按现场资产设置。IdentityExecutor 仅能访问本机网络。其他执行器的通知、存储、设备、Trap 来源和管理 SSH 网段必须按站点登记后再施加出入站规则。UDP 9162 是 Trap 入口，不能按指标端点关闭。
- 数据库/Redis 保持回环；执行面使用受限 Unix socket、服务身份与认证，不新增管理端口。文件交换沿用临时目录、容量限制和审计。扫描、DLP、独立文件授权不能由响应头代替。
- VLAN/主机防火墙、管理入口 mTLS、WAF/IPS、DDoS 上游保护、集中流量采集、DNS/NTP、跨节点 PKI 和多机数据库 TLS 属于现场集成：先确定管理/监控来源、设备目标、恢复通道和证书，再部署验证。RDP 自签首次信任保留；明文协议限可信设备网或独立隧道。私有 CA 不强制不适用的 OCSP stapling。

### 设备连接协议和 Windows 域登录

在「设备管理 → 添加设备」中可登记 SSH、Telnet、RDP、VNC、FTP、SFTP、SMB、NFS 和 WinRM，端口可自定义。单独登记 SMB 或 SFTP 无需添加虚构的终端连接。NFS 不需要设备登录凭据。浏览器交互终端和终端试连仍只接受 SSH、Telnet、RDP、VNC。

RDP 的手动账户、凭据和账户模板支持 NTLM/Kerberos（NLA 协商）及证书登录。域账户可使用 `DOMAIN\user` 或 UPN。证书选择包含匹配 RSA 私钥的 `.pfx`/`.p12`（最大 48 KiB，解包后的登录证书和私钥各不超过 8 KiB）；空口令可留空。导入时验证文件口令，证书与私钥使用凭据密文保存。客户端证书不能替代服务器证书验证。Kerberos 需要登记与 SPN 匹配的 DNS 主机名、可达的 KDC、正确的域配置和对时；证书登录还需要域信任的智能卡登录证书、账户映射和 PKINIT 信任锚。发布包提供 Debian 12 的 PKINIT 客户端模块，域和信任锚由管理员维护。

全量部署通过 `scripts/sql/seed.postgres.sql` 填充清单内的 13 个平台及协议端口，重复执行保留管理员定制。清单中的 WinRM/5985 表示登记端口；ExtraConnection 的 HTTPS 校验仍有效，实际使用应填写服务器的 TLS 监听端口。

## 数据库设备与工作台

设备分组使用不可变的 `groupId` 关联设备和授权。每个部门单独维护默认分组，同部门内名称唯一。新建分组可按部门路径选择授权部门，再选择同部门上级分组；省略部门时使用本人所在部门。创建时省略分组或传入 `DEFAULT` 会按最终归属部门解析。存在在途会话时须先断开连接再归档。归档后再次使用同名会创建独立设备，历史记录保留在原设备上。远程目录只从已授权协议中选择首选项。单协议直接连接，多协议选择后提交一次。

[DBX 发布清单](Plugins/ExtraConnection/dbx/engines.json) 包含 MySQL、PostgreSQL、SQL Server、Oracle、MariaDB、MongoDB、Redis、Snowflake。MySQL 与 MariaDB 使用独立预设并共享驱动。[覆盖表](Plugins/ExtraConnection/dbx/coverage.tsv) 记录适配与真实实例验收状态。测试机 `192.168.40.60` 全量重建后启用数据库工作台，其他环境按系统设置控制。

MongoDB 的工作台按 `_id` 排序，用扩展 JSON 展示文档，翻页受单页大小和会话结果数限制。现代 MongoDB 可在线编辑：保留 `_id`，保存时同时匹配原文档；如果其他人已修改或删除，提示重新查询。超出显示或编辑上限的文档不能从截断预览回写。MySQL/MariaDB 对象树按数据库名筛选表和列。使用域名登记 Oracle、JDBC、MongoDB 或 Redis 设备时，连接使用目标策略批准的 IP，TLS 证书仍按登记域名验证。

管理员可以在「系统管理 → 系统设置 → 数据库连接」禁用驱动、设置连接/查询超时、会话数及结果行数。厂商离线包只接受清单登记的文件大小及 SHA-256；导入需要系统设置操作授权。受管的 Java 运行时及随包驱动的来源和摘要见 [sources.json](Plugins/ExtraConnection/dbx/jdbc/sources.json)。DBX Agent 是 ExtraConnection 的私有子进程，没有独立 Web 入口；浏览器不能指定目标主机。Snowflake 要求登记账户域名；只允许解析到经目标策略批准的地址，禁止客户端 PUT/GET。依赖其他外部端点、浏览器交互登录或 MFA 的账号须单独验证。

每个标签页单独占用连接，查询和事务必须在同一标签继续。SQL 编辑器可执行选区，纯空白选区不执行任何语句；没有选区时按钮明确显示「执行全部 SQL」。取消查询走单独控制槽；主动关闭、登录失效、策略禁用或空闲超时会释放连接。审计只记录操作类别、设备及状态，不写 SQL 正文、结果和数据库密码。关闭工作台功能开关不删除设备配置；测试机全量部署仍按仓库约定清库，不能用作无损回退。

### 数据库工作台：真实设备验收

在装有待验收提交的隔离候选环境中执行。驱动自检、直连工具、Runner 上的临时数据库均不能替代从 ADMS 登录、选择已登记设备、打开工作台这条链路。每个预设单独记录结果。没有目标或厂商驱动时记录缺项，不填写通过。

开始前记录候选提交、DBX 版本、预设 ID、驱动和服务器版本、设备 ID、凭据引用 ID、获准写入的测试范围，以及用于核对结果的作业 ID。不得记录密码、Cookie、操作票据、查询返回的业务数据或驱动私钥。测试数据只能写入负责人指定的测试表、集合或键前缀。

| 预设 ID | 登记与认证重点 | 从工作台验证的操作 |
|---|---|---|
| mysql、mariadb（分别执行） | 分别登记真实 MySQL 和 MariaDB；绑定各自预设的凭据 | 浏览列、分页查询；在带主键测试表修改一行，核对影响行数；无唯一标识的表不能直接改行 |
| postgres | 独立设备和服务器版本；验证主机证书和库名 | 浏览模式、表和列；分页、事务回滚、取消；PostgreSQL 另核对图形编辑和表结构 SQL 预览 |
| sqlserver | 登记 TLS 主机名及目标库，绑定数据库凭据 | 浏览对象、分页查询、指定测试表写入及回滚、取消 |
| oracle | 登记 Oracle 服务名及可验证证书的主机名 | 浏览所属模式；执行 `SELECT 1 FROM DUAL`；指定测试表写入、回滚、取消 |
| snowflake | 登记真实租户域名、账户、仓库、数据库及模式；测试账号具备对应仓库权限 | 核对当前账户和仓库；浏览、分页、写入指定测试表并回滚、取消查询 |
| mongodb | 明确认证库与业务库，以绑定用户登录 | 浏览集合、分页读取；在指定集合插入测试文档、条件替换；另一个标签修改后旧条件不能覆盖新版本 |
| redis | 使用 TLS 单机实例、指定库号以及仅限验收前缀的账户 | 按前缀扫描、核对类型和 TTL、执行单键命令、创建新测试键；同名键不得被覆盖 |

**共同检查**

1. 选择预设并保存设备、平台及绑定凭据，重新打开后核对端口和引擎专属字段。执行实际试连，用另一条无目标权限的测试凭据验证认证失败；不要反复试密码。
2. 用有远程权限的 ADMS 用户打开工作台。不具备该权限的用户不能打开；两个不同用户或登录会话不能操作彼此的标签。禁用驱动、撤销远程权限或登出后，原标签的后续操作应被拒绝。
3. 对支持分页的驱动，在负责人准备的多页测试数据上验证首末页、无重复、无丢行以及最大行数。SQL 对象树也要覆盖上限不是页长整数倍的情况。触达上限后再次翻页不应中断会话。
4. 对支持事务的驱动，在标签 A 写入未提交的测试行，关闭 A，标签 B 查询应看不到该行并能正常写入。用数据库负责人提供的低成本可取消查询检查取消路径；不使用全表笛卡尔积或无界生成数据来制造延迟。
5. 对照审计记录核对用户、设备、操作与结果。按负责人给出的清理范围回收本次测试对象。用同版 ExtraConnection 再回归现有文件传输和 WinRM。

每个测过的预设在 `acceptance.json` 独立记录 `profile`、`driverVersion`、`dbxVersion`、`serverVersion`、`commit`、`evidenceJob` 与 `passed`。基础检查为 `registration`、`authentication`、`browse`、`execute`；适用时增加 `write`、`cancel`。在作业证据中注明不适用项及原因。先用 `npm ci --prefix scripts/dbx-catalog-tools --ignore-scripts` 安装校验工具的锁定依赖。只有可追溯的真实通过记录才能用 `node scripts/dbx-catalog.mjs --write` 生成“已实测”标记。

### 添加设备向导

先从分类卡片选择系统，再选择同类型的连接预设。主机预设依照平台清单的「类型」绑定，例如 BSD 属于 Unix、Windows-RDP 属于 Windows。平台管理支持为新建或已有预设指定类型；没有历史类型的自定义预设位于「其他」。目录服务、云服务和 Web 在绑定预设后可选。

第二步使用首选协议和端口试连。SSH、RDP、VNC、Telnet 显示网关协议握手结果；成功的 SSH 连接同时显示已核验主机公钥的 SHA-256 指纹作为 SSH DeviceID。其他网络协议只测试单个端口，不向未登记的数据库地址发送密码；端口可达不代表认证成功。没有试连权限时明确显示未测试。检查结果和非敏感配置后点击「完成」才登记设备；返回修改需重新试连，无法连接的设备仍可登记供后续维护。

## AgentContainer

Plugins/agentContainer 预留 MCP 服务和 Agent 环境配置。当前仅支持构建时嵌入的 plugin.json 禁用配置及 --check 自检。
部署制品包含独立二进制和配置清单，不注册服务、不提供推理接口、不访问设备，不读取任何模型凭据。
插件验证作业运行自检，部署时比对清单和程序，激活后以服务账号再次校验禁用状态。

## 远程连接验收

网关为一次性回执兑换及连接准备预留 20 秒，活动会话每 5 秒复核，短控制请求仍限 5 秒。
连接准备失败、协议握手失败、状态确认失败和录像入口不可用分别显示固定提示。禁止在日志记录连接参数和票据。
测试机以 Gateway 身份向本机 guacd 逐个发送 SSH、Telnet、VNC 和 RDP 的 select，检查驱动参数与录像合同。
此项不连接目标设备。设备登录、首帧交互和录像回放须另用授权测试设备验收。
