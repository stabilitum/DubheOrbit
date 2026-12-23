# StorageExecutor 迁移登记

受控部署入口 `init.postgres.sh` 创建 schema、加载公共和 API 合同，再执行幂等迁移；运行进程不执行 DDL，不扩大运行角色权限。

| 文件 | 数据库 | 说明 |
| --- | --- | --- |
| `20261116_recording_v2.postgres.sql` | adms_storage | V2 分层 namespace、固定到期与已提交 raw 水位；新测试库初始化时执行，不提供旧录像读取兼容。 |
| `20261103_storage_avatar_retention.postgres.sql` | adms_storage | 新增 nullable `retention_expires_at_ms`，初始化共享 `avatar` namespace、`avatar-default` 和本地目标绑定。历史对象不回填保留期限，不删除现有对象。 |

回滚保留新增列和初始化记录，回退代码及 API 合同即可；已提交的删除墓碑不得撤销或恢复为可写状态。

`20261126_replica_protection.postgres.sql` 保留现有远端地址，新建远端目标在基础目录下使用独立的目标目录。所有本地副本必选且不能移除。格式化仅排队删除所选策略、目标已封存的对象；正在复制时需稍后重试，头像及站点 LOGO 不支持格式化。移除远端策略项不会清空历史数据。如清除本地主副本，原有本地读取将不可用。备份节点仅登记节点及存储库 ID，不参与传输。

远端目标的 `credentialRef` 对应 StorageExecutor 凭据环境文件中的变量前缀，不在策略中保存密钥。上线前可在独立测试目录验证以下权限：

| 类型 | 凭据后缀 | 所需操作 |
| --- | --- | --- |
| S3 | `_ACCESS_KEY_ID`、`_SECRET_ACCESS_KEY`；按需设置 `_REGION`、`_SESSION_TOKEN` | HTTPS 上传、读取对象元数据、删除对象 |
| SFTP | `_USERNAME`、`_PRIVATE_KEY_FILE`、`_KNOWN_HOSTS` | 校验主机密钥，创建目录、上传、下载校验、删除 |
| WebDAV | `_USERNAME`、`_PASSWORD` | HTTPS 逐级 MKCOL、PUT、GET 校验、DELETE |
