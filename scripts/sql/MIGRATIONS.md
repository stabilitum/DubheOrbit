# ADMS-V1 主库（device_manage）迁移清单
### 设备创建与归属

新安装的设备由登记事务确定归属部门、主负责人和最多 16 名协管。未指定归属时，使用创建者的主部门和账号。指定其他负责人时，系统同时写入定向通知和创建者访问授权。默认分组按部门隔离。设备属性编辑保留已有归属。

浏览器通过 `GET /api/v1/my-assets/device-departments` 取得允许登记的部门，通过 `GET /api/v1/my-assets/device-owners` 取得成员及其可负责的目标部门。创建设备支持 `departmentId`、`ownerId`、`coOwnerIds`。服务端在写入时复核选择。隔离库夹具 `device-creation-ownership.postgres.sql` 覆盖缺省归属、16 人边界、重复成员、无效成员和事务回滚。

租户 owner/admin 使用 `POST /api/v1/my-assets/devices/import` 批量导入。平台超管或对客户有管理辖区并具备代建功能点的运营人员使用 `POST /api/v1/tenant/customers/{id}/devices`，其中 `id` 为客户代码。两个入口均提交 `rows` 数组和隐式 `opToken`，一次 1 至 100 条，全部成功返回数量。行必填 `name`、`address`、`platform`。协议默认取选型的首选协议，端口默认取该协议的配置。允许指定 `protocol`、`port`、`groupName`、`description`、`departmentId`、`ownerId` 和 `coOwnerIds`。SSH 必须提供 `sshHostKeyLine`。租户导入非 NFS 设备时提供 `credentialId`。平台代建须指定客户部门和负责人，非 NFS 设备创建为待绑定状态，客户经「编辑设备」绑定凭据后才可连接。


本文件是 `scripts/sql/` 下**日期化迁移脚本适用状态**的单一事实源，用于回答一个此前只能靠读脚本猜测的问题：
**某个 `[0-9]*.sql` 文件到底会不会被执行？为什么？**

## 执行机制（唯一路径）

`scripts/sql/init.postgres.sh` 是主库唯一的初始化/迁移入口（固定 Bash adapter 固定调用它）。它按以下顺序执行：

1. `schema.postgres.sql` —— 仅在基线尚未登记时执行，并记入 `audit.schema_migrations`；
2. `common/database-api-contracts.postgres.sql` 与 `api.postgres.sql` —— 在基线之后执行；
3. **`[0-9]*.postgres.sql`** —— 按名称获取账本事务锁，仅执行尚未登记的文件，DDL 和登记在同一 PostgreSQL 事务内提交；
4. `seed.iam-catalog.postgres.sql`、`seed.postgres.sql` —— 每次部署执行幂等 seed。后者通过 `\ir seed.device-platforms.postgres.sql` 导入平台名称及协议端口；标准目录不含凭据；为每个租户生成独立副本。重复 seed 只补缺项，不覆盖已定制的同名平台。

**因此：只有文件名以 `.postgres.sql` 结尾的日期化脚本会被执行。** 这不是缺陷，而是刻意设计——
仓库同时保留了 MySQL 时代的旧脚本，它们**不得**被改名成 `.postgres.sql`（改名会让 MySQL 方言
在 PostgreSQL 上直接语法报错）。

`common/` 子目录天然不匹配该 glob；其余未匹配文件见下表分类。

## 编号规则（强制）

文件名前缀 `YYYYMMDD` 是**排序号**，不承诺等于真实创建日期。新增迁移必须取比仓库现有最大值更大的编号；
禁止插入小于既有最大值的编号，也禁止重命名已登记文件。原因是增量数据库按账本补执行：先登记高编号、
后插入低编号会让“全新初始化”和“增量升级”产生不同的执行顺序。当前最大编号为 `20270308`。

## 文件清单

| 文件 | 命中 glob | 方言 | 处置依据 |
| --- | --- | --- | --- |
| `20260421_fix_device_credentials_lob.sql` | 否 | MySQL | 含 `MODIFY COLUMN` 与 `DATABASE()`；**不执行、不改名**。其内容已并入 `schema.postgres.sql` 的全新基线。 |
| `20260430_multi_protocol_devices.sql` | 否 | MySQL | 含 `MODIFY COLUMN`、`PREPARE stmt`、`DATABASE()`；**不执行、不改名**。其内容已并入基线。 |
| `20260806_snmp_action_dispatch.sql` | 否 | PostgreSQL | 自述为 PG 方言且幂等，但其表已随 SNMP 权威迁出主库（见 `20260821_remove_main_snmp_authority.postgres.sql`）；**保留为历史存证，不执行**。 |
| `20260806_snmp_action_rules.sql` | 否 | PostgreSQL | 同上，表已迁往 `adms_snmp`；**保留为历史存证，不执行**。 |
| `20260806_snmp_trigger_rules.sql` | 否 | PostgreSQL | 同上；**保留为历史存证，不执行**。 |
| `20260807_device_ssh_host_key_line.sql` | 否 | PostgreSQL | 其列已并入 `schema.postgres.sql` 基线；**不执行**。注意该文件头部注释曾断言"由 init.postgres.sh 按文件名顺序自动应用"，**与实际行为相反**，该注释已在本轮更正为「不执行，仅历史存证」。 |
| `20260810_notification_outbox.sql` | 否 | PostgreSQL | 自述"Development deployments always create a new database from schema.postgres.sql"；**不执行**。 |
| `20260821_remove_main_snmp_authority.postgres.sql` | **是** | PostgreSQL | 主库 SNMP 第二权威清理，退出主库的历史监控数据结构。 |
| `20261012_user_avatar_object.postgres.sql` | **是** | PostgreSQL | UPG-01 方案 A：为 `data.iam_users` 增加 `avatar_operation_id` / `avatar_wrapped_dek` / `avatar_mime` 三列，保存 StorageExecutor 的对象句柄与**受保护 DEK**（不存图片本身）。全部 `ADD COLUMN IF NOT EXISTS`，**幂等**。 |
| `20261014_audit_logs_view.postgres.sql` | **是** | PostgreSQL | PLAN-03 §10 M3+M5：`audit_logs` 重命名为 `audit_logs_legacy`（旧数据不迁），新建同名 **UNION 视图**（旧表 + `audit.audit_event`），并把 `api.insert_audit_log` 改为只写 `audit_event`（经 v2）。**必须同批**：只改写入会让新审计立刻从审计页消失。重命名用 `DO` 块判存在、视图与函数用 `CREATE OR REPLACE`，**幂等**。写入侧对 `action`/`aggregate_*` 做 token 净化、非法 JSON 包进 `detail.raw_detail`，保证**审计总能写进去**。 |
| `20261101_iam_user_groups_contract.postgres.sql` | **是** | PostgreSQL | 部门管理合同修复：为受管旧数据库幂等补齐部门保护、层级和展示字段，并只对空路径/非法深度做安全回填；不删除、不重建既有部门数据。 |
| `20261106_audit_actor_display.postgres.sql` | **是** | PostgreSQL | 幂等新增 nullable `actor_name`；审计视图优先显示写入时的用户名，再按稳定用户 ID 查询名称；来源缺省为后端服务。不回填无法证明的历史操作人。 |
| `20261116_recordings_manager_v2.postgres.sql` | **是** | PostgreSQL | 破坏性录像 V2：独立 generation、租约任务、加密对象定位与持久水位；只适用于本轮重建测试库，不兼容旧录像。 |
| `20261117_device_probe.postgres.sql` | **是** | PostgreSQL | 新增设备备选探测配置、观测来源与时间，提供受限写函数和设备版本竞争检查；列与函数幂等，不覆盖既有观测。 |
| `20261120_credential_decisions.postgres.sql` | **是** | PostgreSQL | 为 IAM 凭据操作持久化提交决议，供 Auth 恢复任务核对。 |
| `20261120_virtual_node_endpoint.postgres.sql` | **是** | PostgreSQL | 将节点地址唯一约束改为部分唯一索引；仅 `virtual` 且地址为 `255.255.255.255:784` 时允许复用，不改名称唯一性、不改写数据，幂等。 |
| `20261124_device_groups.postgres.sql` | **是** | PostgreSQL | 干净安装时建立租户资产与分组的复合约束和强制 RLS；每个新租户在创建事务中获得独立 DEFAULT 分组，本地物理节点由平台共享。 |
| `20261126_credential_page.postgres.sql` | **是** | PostgreSQL | 按模板分类和稳定顺序为凭据分页建立表达式索引。 |
| `20261126_device_owner.postgres.sql` | **是** | PostgreSQL | 设备负责人外键、非空负责人部分索引和赋值接口。 |
| `20261126_device_platforms.postgres.sql` | **是** | PostgreSQL | 平台预设、设备连接方式和凭据关联；内置 Windows 和 Linux。 |
| `20261128_extra_connection.postgres.sql` | **是** | PostgreSQL | 允许为设备追加 FTP 连接方式；保留现有终端协议与数据。 |
| `20261128_protocol_catalog.postgres.sql` | **是** | PostgreSQL | 允许九种设备连接协议，包括独立的 SMB、SFTP 和 NFS 设备。 |
| `20261129_database_profiles.postgres.sql` | **是** | PostgreSQL | 扩展可登记的网络数据库协议和连接参数，保留设备及已有凭据。 |
| `20261130_tenant_asset_credentials.postgres.sql` | **是** | PostgreSQL | 仅干净安装：凭据、设备账户和连接方式强制租户 RLS；主凭据与附加账户均需通过同租户复合外键。 |
| `20261201_tenant_audit.postgres.sql` | **是** | PostgreSQL | 干净安装时按可信事务给审计事件加租户归属，并保存操作者的租户 UUID、当时代码与用户名；租户日志仅返回本租户事件。 |
| `20261202_tenant_platform_batch.postgres.sql` | **是** | PostgreSQL | 以同租户事务批量修改连接选型备注或删除选型；保护内置和在用选型。 |
| `20261203_tenant_department_child.postgres.sql` | **是** | PostgreSQL | 在当前租户授权部门下创建子部门，路径从已锁定父部门派生。 |
| `20261204_tenant_department_properties.postgres.sql` | **是** | PostgreSQL | 校验编辑授权和原值后修改部门属性，保护内置部门。 |
| `20261205_tenant_role_properties.postgres.sql` | **是** | PostgreSQL | 当前租户在授权部门修改非内置角色的名称和备注，并检查编辑原值。 |
| `20261206_tenant_role_create.postgres.sql` | **是** | PostgreSQL | 限制新建角色的部门和委派范围。 |
| `20261207_remote_directory.postgres.sql` | **是** | PostgreSQL | 远程资产目录按租户、设备授权和协议过滤。 |
| `20261208_remote_session_tenant.postgres.sql` | **是** | PostgreSQL | 从可信上下文设置会话归属，约束协议、端口和状态更新。 |
| `20261209_recording_tenant.postgres.sql` | **是** | PostgreSQL | 录像、回放票据、作业及媒体对象强制按租户隔离；后台按会话或有效租约取得归属。 |
| `20261210_tenant_user_contacts.postgres.sql` | **是** | PostgreSQL | 修改用户联系方式前校验目标的全部任职部门、角色和原值，排除本人及内置管理员。 |
| `20261211_tenant_user_creation.postgres.sql` | **是** | PostgreSQL | 租户部门用户创建与角色、资源委派。 |
| `20261212_tenant_alerts.postgres.sql` | **是** | PostgreSQL | 告警投影绑定登记设备；读取检查设备授权。 |
| `20261223_tenant_device_batch.postgres.sql` | **是** | PostgreSQL | 按明确设备授权批量编辑或删除本租户设备。 |
| `20261224_tenant_device_edit.postgres.sql` | **是** | PostgreSQL | 在租户编辑锁内更新设备，并收回运行账号对旧函数的执行权限。 |
| `20261225_tenant_department_status.postgres.sql` | **是** | PostgreSQL | 部门启停检查原状态和上级管理范围。 |
| `20261225_tenant_device_monitoring.postgres.sql` | **是** | PostgreSQL | 按租户和设备授权读取或保存监控预设。 |
| `20261226_device_initial_assignment.postgres.sql` | **是** | PostgreSQL | 新设备登记时显式分配给有委派权限的创建者。 |
| `20261227_tenant_package_edit.postgres.sql` | 是 | PostgreSQL | 为自定义套餐增加编辑版本与审计，功能变化撤销绑定租户的旧会话。 |
| `20261228_tenant_role_features.postgres.sql` | 是 | PostgreSQL | 角色功能委派受部门、套餐和操作者权限约束，使用版本防止覆盖并发授权。 |
| `20261229_tenant_user_role_assignment.postgres.sql` | 是 | PostgreSQL | 新建用户时允许内置租户管理员在已授权部门分配可完整委派的自定义角色。 |
| `20261230_device_method_account.postgres.sql` | 是 | PostgreSQL | 远程、数据库及 FTP 在同一租户内按协议使用设备选定的账号。 |
| `20261231_tenant_preferred_platform.postgres.sql` | 是 | PostgreSQL | 每租户每系统最多一个默认选型；并发改动返回冲突。 |
| `20270101_actor_recordings.postgres.sql` | 是 | PostgreSQL | 前台录像读取统一校验租户、本人、当前设备授权及删除状态，保留基础表 RLS。 |
| `20270102_device_observation.postgres.sql` | 是 | PostgreSQL | 按有效租户、设备和版本约束后台状态写入。 |
| `20270103_tenant_visit.postgres.sql` | 是 | PostgreSQL | 登记单一目标租户的限时平台授权及其生命周期。 |
| `20270104_tenant_code_epoch.postgres.sql` | 是 | PostgreSQL | 锁定租户内部 UUID，改码、停用及换包推进会话代次。 |
| `20270105_tenant_code_requests.postgres.sql` | 是 | PostgreSQL | 客户管理员提交或撤回改码申请；超管按原提案批准或拒绝，结果关联审计。 |
| `20270106_platform_department_root.postgres.sql` | 是 | PostgreSQL | 平台超管在启用的目标租户下创建受保护的顶级部门；同一入口函数按可选父部门校验归属、继承路径并审计子部门创建。 |
| `20270107_platform_department_directory.postgres.sql` | 是 | PostgreSQL | 显式平台超管按目标租户读取部门目录，无成员明细及写权限。 |
| `20270108_platform_department_members.postgres.sql` | 是 | PostgreSQL | 超管按公司及部门分页读取成员摘要，审计目标及实际主体。 |
| `20270109_self_login_preference.postgres.sql` | 是 | PostgreSQL | 个人默认登录租户按 UUID 保存，仅可选择本人归属，清除后恢复按账号定位。 |
| `20270110_platform_department_properties.postgres.sql` | 是 | PostgreSQL | 超管复验后编辑指定公司的可编辑部门展示属性，核对旧值并审计。 |
| `20270111_customer_asset_assignment.postgres.sql` | 是 | PostgreSQL | 运营客户归属数据库合同：平台分配、版本校验、撤回与审计。 |
| `20270111_platform_jurisdiction.postgres.sql` | 是 | PostgreSQL | 区分平台管理与审计辖区，按辖区解析客户。 |
| `20270112_operator_customer_directory.postgres.sql` | 是 | PostgreSQL | 系统租户运营客户分页目录：按同一角色范围、当前分配和套餐约束。 |
| `20270113_directory_operator_provision.postgres.sql` | 是 | PostgreSQL | 超管在系统租户运营部门开通受限名册账号，复用部门内同范围预设角色。 |
| `20270114_operation_scope_length.postgres.sql` | 是 | PostgreSQL | 票据用途扩展到 192 字节，与后端上限一致；仍须完整匹配用途。 |
| `20270115_customer_followup.postgres.sql` | 是 | PostgreSQL | 客户跟进使用独立角色权限；客户转交后重新校验归属，写入与审计同事务。 |
| `20270116_customer_account_usage.postgres.sql` | 是 | PostgreSQL | 仅为运营名册本页已授权客户汇总启用账号数。 |
| `20270117_customer_transfer.postgres.sql` | 是 | PostgreSQL | 主管在同一授权角色覆盖的部门间转交客户；版本及审计在同一事务提交。 |
| `20270118_code_request_grants.postgres.sql` | 是 | PostgreSQL | 改码申请和审批复核原申请人同一角色的提交接口；目录单独检查读取权。 |
| `20270119_customer_code_proposals.postgres.sql` | 是 | PostgreSQL | 运营主管按独立权限提交客户改码提案；平台复核原角色与客户归属版本。 |
| `20270120_customer_package.postgres.sql` | 是 | PostgreSQL | 主管在分配范围内切换已有套餐，复核部门、分配版本和租户代次。 |
| `20270121_business_consent.postgres.sql` | 是 | PostgreSQL | 本人复验签发限时同意，记录双边身份版本、提供本人列表与撤销并审计，不建立代办会话。 |
| `20270122_business_acceptance.postgres.sql` | 是 | PostgreSQL | 具名受托人收件箱；接受和退出绑定主登录摘要及绝对期限，复查双边身份。 |
| `20270123_consented_notices.postgres.sql` | 是 | PostgreSQL | 公告代办逐次检查授权，复用本人可见范围；已读回执原子记录双身份。 |
| `20270124_personal_apps.postgres.sql` | 是 | PostgreSQL | 建立个人应用公开属性名册，不存储调用密钥。基表强制 RLS；运行角色经 `api.personal_app_directory` 仅能读到当前会话本人获准的属性、总数及详情。新权限须由套餐及角色明确授予。 |
| `20270125_personal_app_keys.postgres.sql` | 是 | PostgreSQL | 独立保存个人密钥摘要、签发身份版本及租户版本。运行角色无直接摘要读取权限；签发、轮换、永久停用及审计在同一事务完成。该迁移不向默认套餐授予密钥管理权限。 |
| `20270126_personal_app_identity.postgres.sql` | 是 | PostgreSQL | 为个人应用摘要建立唯一索引。专用查验函数从匹配的凭据确定租户及所有者，逐次核对有效期、身份版本和调用权限，成功审计与查验处于同一事务。此接口不授予人员主会话。 |
| `20270127_consented_overview.postgres.sql` | 是 | PostgreSQL | 新增 `api.consented_dashboard_overview`，仅在有效代办上下文内读取授权人的租户统计，执行后恢复主登录的数据库上下文。 |
| `20270128_delegated_actor_log.postgres.sql` | 是 | PostgreSQL | 为新产生的跨租户代办事件记录受托人本人可读的审计摘要，不复制客户事件详情。 |
| `20270129_supervisor_permissions.postgres.sql` | 是 | PostgreSQL | 支持一次开通同时拥有提案和套餐权限的主管；不修改已有账号或角色。 |
| `20270130_personal_app_detail.postgres.sql` | 是 | PostgreSQL | 应用详情复用本人读取授权，在同一快照返回公开签发标识。轮换、停用、到期或授权代次变化后不再返回旧标识。 |
| `20270131_audit_reader_grant.postgres.sql` | 是 | PostgreSQL | 审计读取接口与数据范围取自同一有效角色；撤销接口即时收回对应范围。 |
| `20270201_delete_unused_package.postgres.sql` | 是 | PostgreSQL | 平台超管可删除未绑定且非默认的套餐，检查版本并记录原因。 |
| `20270202_platform_department_move.postgres.sql` | 是 | PostgreSQL | 超管在选定公司或主管在单个角色覆盖的子树内移动子部门、更新后代路径，推进该租户授权版本并审计。 |
| `20270203_emergency_visit_review.postgres.sql` | 是 | PostgreSQL | 应急访问必须绑定有效独立复核人；干净 seed 默认关闭，复核记录独立于短期授权保留。 |
| `20270204_device_diagnosis.postgres.sql` | 是 | PostgreSQL | 客户对单台设备签发具名、限时、可撤销的状态诊断工单。读取时复查双方授权；首次成功查看时向签发人和本客户在岗管理员投递实名通知。 |
| `20270205_diagnosis_nodata.postgres.sql` | 是 | PostgreSQL | 报告绑定工单设备已有无数据规则的等待秒数；主库登记批准版本、执行分发和回执，规则本身由 SNMP 执行库更新。 |
| `20270206_iam_tenant_rls.postgres.sql` | 是 | PostgreSQL | IAM 用户、部门、角色、成员、绑定与邀请码启用租户行级安全；登录与会话恢复改走最小字段 SECURITY DEFINER 函数；角色子表继承所属角色的可见性。 |
| `20270207_recording_management.postgres.sql` | 是 | PostgreSQL | 删除及限期保留录像时锁定本人、设备分配、套餐和角色授权；存储下发前复查，排队后撤权则持久化取消。 |
| `20270208_unified_login.postgres.sql` | 是 | PostgreSQL | 按明确租户 ID 定位账号并原子消费验证码。旧版本可继续调用三参数登录函数。 |
| `20270209_platform_iam_directory.postgres.sql` | 是 | PostgreSQL | 按客户租户管理账号和角色的显示名称，保留目标及操作者审计。 |
| `20270210_department_metadata.postgres.sql` | 是 | PostgreSQL | 平台与授权部门目录返回创建时间、可追溯创建人和管理员。 |
| `20270211_customer_iam_commands.postgres.sql` | 是 | PostgreSQL | 客户用户及角色维护、套餐授权与凭据版本同步。 |
| `20270212_department_account_actions.postgres.sql` | 是 | PostgreSQL | 部门账号删除、重置密码按所属部门与专用权限约束。 |
| `20270213_role_member_directory.postgres.sql` | 是 | PostgreSQL | 按会话与目标客户分页查询角色成员和候选。 |
| `20270214_asset_ownership.postgres.sql` | 是 | PostgreSQL | 登记资产负责人、协管及创建者授权。 |
| `20270215_member_scopes.postgres.sql` | 是 | PostgreSQL | 统一用户主部门和默认数据范围，复验邀请委派权限。 |
| `20270216_asset_lifecycle.postgres.sql` | 是 | PostgreSQL | 处理协管接管、认领、部门冻结和归档。 |
| `20270217_asset_scope.postgres.sql` | 是 | PostgreSQL | 按当前租户、主部门、所有权、协管与显式授权计算设备读、连接、管理和认领范围。设备或组级拒绝按动作优先，组规则向子组继承。 |
| `20270220_tenant_role_duties.postgres.sql` | 是 | PostgreSQL | 定义租户系统角色和职责冲突。 |
| `20270221_asset_transfer.postgres.sql` | 是 | PostgreSQL | 在同一部门内交接设备并校验归属版本。 |
| `20270221_credential_scope.postgres.sql` | 是 | PostgreSQL | 凭据保持独立归属。owner、admin 和主管依范围维护，auditor 只读；成员经获准设备与已绑定协议使用。运行账号经元数据视图及操作复验函数读取，批量更新或删除共用一次提交。 |
| `20270222_department_asset_transfers.postgres.sql` | 是 | PostgreSQL | 按审批和归属版本处理跨部门及批量交接。 |
| `20270223_cross_tenant_transfers.postgres.sql` | 是 | PostgreSQL | 双边审批跨租户转移，在目标新建并归档来源资产。 |
| `20270223_device_import.postgres.sql` | 是 | PostgreSQL | 租户导入和平台代建共用设备归属校验。 |
| `20270224_asset_capabilities.postgres.sql` | 是 | PostgreSQL | 按单设备、单动作签发用户委托和四眼工单。检查双方角色、设备范围、DENY、归属版本与租户代次。 |
| `20270225_session_supervision.postgres.sql` | 是 | PostgreSQL | 按审计职责和设备范围终止活动会话。 |
| `20270226_workspace_revision.postgres.sql` | 是 | PostgreSQL | 按资产、部门和辖区变更推进工作区版本。 |
| `20270227_emergency_jurisdiction.postgres.sql` | 是 | PostgreSQL | 按具名运营员的管理辖区签发和复核应急访问。 |
| `20270228_shadow_sessions.postgres.sql` | 是 | PostgreSQL | 保存影子登录绑定，记录真实操作者、目标用户和资产变更。 |
| `20270301_read_model_versions.postgres.sql` | 是 | PostgreSQL | 维护常驻目录与站点展示配置的版本和事务变更通知。 |
| `20270302_shadow_page_receipts.postgres.sql` | 是 | PostgreSQL | 按影子会话和导航 UUID 幂等登记页面访问。 |
| `20270303_directory_revision.postgres.sql` | 是 | PostgreSQL | 固定用户、角色和部门 UUID，按租户及授权映射维护读取版本。 |
| `20270304_tenant_read_models.postgres.sql` | 是 | PostgreSQL | 按租户推进工作台公告版本。 |
| `20270305_device_layout_versions.postgres.sql` | 是 | PostgreSQL | 固定设备 UUID，协议和账号绑定按设备独立推进布局版本。 |
| `20270306_directory_batches.postgres.sql` | 是 | PostgreSQL | 按语句与租户推进用户目录版本，忽略仅修改登录时间的更新。 |
| `20270307_role_members.postgres.sql` | 是 | PostgreSQL | 按主体顺序加锁并返回实际推进前的成员版本。 |
| `20270308_connection_credential.postgres.sql` | 是 | PostgreSQL | 按操作规划凭据复核查询，保持原有签名、授权条件和语句快照。 |

资产授权由 `PUT /api/v1/my-assets/grants` 和 `PUT /api/v1/my-assets/denials` 维护。请求字段为 `targetKind`、`target`、`userId`、`action`、`remove`、`reason`、`opToken`。设备和分组可授予读、连接，拒绝规则另支持部门和管理动作。变更同时检查成员和目标范围。撤销租户拒绝规则需租户 owner。设备负责人或租户管理员可经 `POST /api/v1/my-assets/devices/{id}/creator-grant/revoke` 提交 `reason` 与 `opToken` 收回代建者访问权。

设备页的「临时授权」使用 `/api/v1/my-assets/capabilities`。POST 提交 `kind`（`delegation` 或 `work_order`）、`device`、`partner`、`action`、`protocol`、`minutes`、`reason`、`opToken`。读权限限设备名册；连接须选 SSH、RDP、Telnet 或 VNC 之一。委托最长七天，工单最长一天，由指定审批人使用 `POST /{id}/approve` 处理。任一方可使用 `POST /{id}/close` 关闭。审批和关闭均提交原因及绑定工单 ID 的操作票据。双方可通过 GET 查看记录。重新打开设备名册、建立或复核活动连接时，按当前服务端时间及双方版本核验。

## 为什么不改成全跑

StorageExecutor 独立数据库迁移见 `Plugins/storageExecutor/scripts/sql/MIGRATIONS.md`，不参与主库迁移 glob。

把 glob 放宽到 `[0-9]*.sql`（或把旧文件改名）会：

1. 让两个 MySQL 方言文件在 PostgreSQL 上直接报语法错误，初始化失败；
2. 让三个 SNMP 脚本重建主库已废弃的 SNMP 表，破坏"主库只保留 alerts 脱敏投影"的权威边界。

两者都与不可变部署合同冲突。

## 维护约定

- 新增日期化迁移必须是 `YYYYMMDD_<描述>.postgres.sql`，且必须是 PG 方言、可重复执行（幂等）。
- 新增日期化文件后**必须**在本表登记一行，否则 `verify:ci` 失败。
- `.gitlab/ci/verify.yml` 的 `verify:ci` 会断言：每个日期化文件都在本表出现、`命中 glob` 列
  与实际文件名一致、`方言` 列与文件内容的方言特征一致。

设备列表的批量改分组只写分组字段；每台设备分别授权并记录结果。节点、分组与凭据的批量编辑不提交留空字段。DEFAULT 不可删除；仍被设备引用的分组必须先迁出设备。

批量启停角色、脚本及动作/触发规则沿用各对象现有写权限，每次提交一条记录。主库、IDCL 库与 SNMP 库各自的 `api` 状态写入函数只更新启停标记和修改时间，不重写规则、脚本正文或授权矩阵。内置角色不可修改，角色状态变化沿用绑定用户的权限版本失效流程。只读日志和审计明细可批量选择查看，不允许修改原始证据。

使用 `psql -X -v ON_ERROR_STOP=1 -d <业务库> -f scripts/sql/audit-indexes.psql` 可在一致的只读快照中检查外键引用侧索引、不可用索引和未验证约束。CI 对隔离的主库、存储、SNMP 和认证库运行此检查。外键缺少完整 B-tree 前缀是审查线索；小表或已有适用部分索引的表不一定需要新索引。凭据分页按模板标记、更新时间、名称和唯一 ID 排序；索引用于分类和排序，不加速任意子串匹配。

用户目录使用当前会话的租户、操作者和部门授权查询。列表和属性分别授权；属性不返回无权查看的任职部门。在新租户初始化时，默认分组和连接选型触发器仅在当前事务内切换租户，并在返回前恢复调用方原值。

干净安装按文件名执行 `20261206_tenant_role_create.postgres.sql`。`data.role_creation_targets` 和 `api.create_tenant_role` 共用租户、创建权限和有效部门范围；创建角色不授予功能或接口；自定义范围还原子保存所选部门，租户复合外键和行级策略约束其归属。组织域的全部范围限本租户；只有创建动作的同一来源角色已具备此范围时才能转授。相同编码可以在不同租户使用。

`20261207_remote_directory.postgres.sql` 和 `20261208_remote_session_tenant.postgres.sql` 依次建立远程目录与会话授权视图。后者只支持从空库安装；通过会话事务的租户上下文确定归属。设备连接使用登记的协议和端口，兑换和活动检查复用同一授权视图。终态会话不允许被迟到的活动回执重新激活。

### 部门用户创建

干净安装执行 `20261211_tenant_user_creation.postgres.sql`。授权的租户管理员在用户管理或部门成员页创建用户；角色只能选本部门本人实际持有且可分配的非内置角色，资源只能选本租户本人已有的明确授权，留空不分配。`GET /api/v1/usage/user-creation` 分页返回可委派选项；同路径 POST 使用一次性 `usage.user.write` 票据，拒绝外部指定用户 ID 或租户。密码交由 IdentityExecutor；部门、授权、凭据提交决议和审计共用一笔数据库事务。旧用户保存接口不向租户开放。

### 租户告警记录与实时列表

干净安装执行 `20261212_tenant_alerts.postgres.sql`。SNMP 事件通过登记设备 ID 确定租户；已删除的设备 ID 保留归属记录，拒绝迟到事件和重新归属。告警基表强制行级安全，同时检查租户、设备授权和有效接口权限。前端实时列表每三秒重新读取已授权快照；不订阅旧的全局广播。测试只使用 CI 临时 PostgreSQL 实例。

### 设备批量操作

`20270217_asset_scope.postgres.sql` 替换 `20261223_tenant_device_batch.postgres.sql` 的批量设备写入函数。逐设备按 ID 排序取锁，同时检查功能点和管理范围。任一目标失败会回滚整批操作。删除动作归档设备并保留历史。

`20261224_tenant_device_edit.postgres.sql` 增加租户设备编辑锁及受授权保护的更新函数。安装阶段收回运行账号对旧更新函数的执行权限；设备数据及已有分配保持不变。

`20261225_tenant_department_status.postgres.sql` 把启停状态纳入部门属性的原值校验，允许有权限的上级恢复直属部门，不放开停用角色的写入范围。

干净安装时，`20261207_remote_directory.postgres.sql` 分别建立 guacd 目录与数据库工作台的授权视图。后者只接受显式登记的 `db:` 连接方式，复用当前租户、设备分配、角色与套餐范围；工作台连接计划在一个快照中读取端口、参数和协议匹配的账户。工作台状态查询的权限随 IAM 目录 seed 安装，不变更已有连接方式或凭据内容。

- `20261225_tenant_device_monitoring.postgres.sql`：监控读写分别锁定当前租户、资源分配、有效角色、接口授权及套餐。

`20270214_asset_ownership.postgres.sql` 将设备登记、部门、负责人、创建者读及连接授权放入同一事务。`20270217_asset_scope.postgres.sql` 将用户默认范围、所有权和授权纳入管理、连接、录像与告警查询。SELF 的普通显式授权受租户 `self_grants_enabled` 控制。所有权和创建者授权均须配合相应功能点。

`20270223_device_import.postgres.sql` 提供租户批量导入和平台代建。租户 owner/admin 通过 `POST /api/v1/my-assets/devices/import` 提交 `rows` 和 `opToken`。每批 1 至 100 台，每台最多 16 名协管。每行必填 `name`、`address`、`platform`，可填 `protocol`、`port`、`departmentId`、`ownerId`、`coOwnerIds`、`groupName` 和 `description`。SSH 需提供 `sshHostKeyLine`，租户导入需要凭据的协议时须填 `credentialId`。任一项失败则整批回滚。

平台超管可在「新增运营账号」中单独勾选「允许为管理辖区内的客户代建设备」。获授权的运营账号和超管可通过 `POST /api/v1/tenant/customers/{code}/devices` 提交同样的结构，必须指定目标部门与其子树内的负责人。代建设备由客户自行绑定凭据，绑定前禁止连接。审计记录保留平台操作者、目标租户和请求 ID。

租户所有者或管理员持有 `asset.self-grants.configure` 时，可在「系统设置 → 资产授权」修改本租户策略，初值关闭。`GET /api/v1/my-assets/self-grant-policy` 返回当前布尔值，`PUT` 提交 `expected`、`enabled` 和 `opToken`。并发修改返回 409。变更与原值、新值、请求 ID 和操作者审计同事务提交。下一次资产查询直接读取租户策略。

`20270102_device_observation.postgres.sql` 将后台状态写入限定为当前启用租户、具有设备查看能力的套餐和匹配版本的登记设备。重复或过期观测不触发事件；旧写入入口沿用相同约束。

`20270103_tenant_visit.postgres.sql` 为经过密码复验的平台登录保存单一目标租户的临时授权。授权不能超过 15 分钟或父登录截止时间，读取不续期；平台账号权限版本必须与父登录签发时一致，变更后立即拒绝旧授权；授权、退出和回收均记录平台操作者、目标租户及事件当时的目标业务代码。账本采用强制 RLS，运行角色不能直接读取登录摘要。此迁移不授予资源权限，也不改变租户会话。

平台超管经 `/platform/cross-transfers` 发起交接，来源与目标租户 owner 经各自的 `/my-assets/cross-transfers` 审批。执行时再次验证双方身份、角色有效授权、租户与归属版本，以及活动连接和未结工单。发起方可撤回待处理工单后重新提交。目标租户获得待绑定凭据的新设备 ID。

启用内置租户审计角色后，具有 `tenant.session.supervise` 功能的审计员可在「审计日志 → 活动会话」终止本租户的远程会话。终止原因与状态变更同事务提交，在线网关在授权复查时断开连接。

`20270222_department_asset_transfers.postgres.sql` 保存同租户跨部门转移工单。向 `POST /api/v1/my-assets/department-transfers` 提交 `targetDepartmentId`、`ownerId`、`reason`、`devices: [{deviceId, ownershipVersion}]` 与 `opToken`，返回工单 UUID。一次可转移至同一目标部门和负责人名下的 1 至 100 台设备。列表使用同路径 GET，支持 `after` UUID 和 1 至 100 的 `limit`。

目标主管通过 `POST /api/v1/my-assets/department-transfers/{id}/review` 提交 `slot`（`manager`）、`approve`、`reason` 和 `opToken`。主管发起或批量工单须由另一位租户管理员以 `admin` 岗位审批。拒绝即关闭，发起人不能审批。由 owner 或 admin 向 `POST /api/v1/my-assets/department-transfers/{id}/execute` 提交 `opToken`，成功返回转移设备数。三次写入的票据用途分别为 `asset.transfer.request`、`asset.transfer.review:<工单UUID>:<岗位>:<true或false>`、`asset.transfer.execute:<工单UUID>`。源设备移入目标部门默认组，保留仍合格的协管和原有显式授权。任一设备版本或审批资格变化时整单失败，修正后按最新版本重新发起。

平台应急复核：干净安装不预设复核人。独立数据库管理人员在主业务库运行 `maintenance/appoint-emergency-reviewer.psql`，以 psql 变量 `username` 指定已核实身份的系统租户非超管账号；撤任使用 `maintenance/remove-emergency-reviewer.psql`。两项操作均记录数据库操作者。授权版本改变后需重新任命；撤任不清理历史结论。业务运行账号不负责任命。

`20270205_diagnosis_nodata.postgres.sql`：工单报告按版本绑定客户批准，仅允许调整目标设备已有无数据规则的等待秒数。替换后原批准失效；主库在发送前持久化分发意图，记录双方审计；过期未决报告按权威回执对账，恢复查询及结算均不保留原操作者身份。

## 部门角色、邀请和目录读取契约

本版采用干净重建。自定义角色创建和属性变更提交 groupId 与 scope，取值为 TENANT、DEPT、DEPT_SUBTREE。属性修改的 before 和 after 同时携带部门和范围。角色功能按所属部门独立求并集，主管使用授权部门，普通成员使用 SELF。部门预置两种成员角色。角色仍有有效邀请时先撤销邀请再调整作用域。

用户创建提交部门和角色列表。目录缓存按租户、操作者、授权版本、目录版本和查询摘要隔离，联系方式按当前请求补齐。邀请管理入口位于用户管理。链接通过 fragment 传递一次性展示的凭据，预览不占名额，注册返回租户标识，用户随后在登录页认证。远程工作区在独立标签打开，显示首帧后进入已连接状态，断开后重新授权。
