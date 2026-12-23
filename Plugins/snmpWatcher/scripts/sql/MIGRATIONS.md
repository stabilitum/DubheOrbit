# SNMP-Watcher 数据库迁移清单

SNMP-Watcher 的 `init.postgres.sh` 独立执行本目录中的 `[0-9]*.postgres.sql` 文件。

| 文件 | 状态 | 说明 |
| --- | --- | --- |
| `20260821_add_snmp_runner_config.postgres.sql` | 已执行 | runner 配置基线兼容迁移。 |
| `20261101_snmp_oid_metadata.postgres.sql` | 待部署 | 增加 OID 元数据、来源格式、来源指纹和解析警告字段，保留 `oids_json` 兼容旧版本。 |
| `20261220_tenant_action_rules.postgres.sql` | 待部署 | 按租户隔离动作规则；若旧库含无归属规则则拒绝迁移。 |
| `20261221_tenant_dispatch.postgres.sql` | 待部署 | 队列按租户隔离，目标许可默认空；不自动迁移无归属的待发消息。 |
| `20261222_tenant_trigger_rules.postgres.sql` | 待部署 | 通配规则限本租户登记设备，状态按租户、规则、设备、监控项隔离；拒绝自动认领旧数据。 |

平台维护者在独立 SNMP 库为获准的租户登记 `data.snmp_notification_grants(tenant_id,channel,target,profile)`；运行账号只有读权限。升级通知按 `email` 验证。停用租户、移除套餐能力、撤销目标或替换适配器会在下次认领时使已排队的通知成为死信，已交给外部服务的通知不可撤回。
- `20261223_notification_replay_scope.postgres.sql`：移除不限定告警的旧重放入口。

- `20261224_monitoring_origin.postgres.sql`：设备监控绑定唯一租户；有无归属的历史配置、采样或租约时拒绝自动升级。

`20270205_diagnosis_nodata.postgres.sql`：SNMP 独立库以租户、具体设备、规则类型、旧秒数及修订号核对变更。执行回执与规则更新同事务写入，同版本重试不产生第二次修改。候选按工单设备和规则类型过滤；设备退役、规则编辑或分发过期时拒绝写入。对账在同一报告锁下读取已应用的修订号，或封存未执行的版本。
