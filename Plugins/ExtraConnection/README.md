# ExtraConnection

ExtraConnection 是由 systemd 按请求启动的 Go 组件。只有 RDaemon 账户可以打开 `/run/devicemanage/extra-connection.sock`。浏览器只提交当前会话、相对路径和文件；服务器检查权限、会话归属、当前设备、目标地址策略和绑定的 FTP 账户。FTP 传输本身没有加密，应部署在可信设备网络。

在设备的连接方式中保留一个终端协议，添加 FTP 端口并绑定 FTP 密码凭据。有“远程文件浏览”权限的用户进入已连接的非 RDP 会话后，可从状态栏打开文件浏览器。拖入文件夹会递归创建目录；上传结束后才将同目录临时文件重命名为指定名称。单文件最多 500 MiB。RDP 保留 FileExchanger 和任务中心。

## 本机通信契约

请求由 4 字节网络序长度和 UTF-8 JSON 头组成，限定目标 IP、端口、协议、凭据和操作。上传紧随 `Size` 个正文字节和一个 `0xa5` 提交字节。客户端断开或缺少提交标记时不提交远端文件。列表、创建目录和上传返回 JSON；下载返回一行 JSON、若干 4 字节网络序长度与对应原始字节，以零长度结束，缺少零长度帧视为失败。

文件适配器为 FTP（被动模式，不信任 PASV 返回的 IP）、SFTP（校验预置 SSH 主机公钥）、SMB2/3（签名及 NTLM）和 NFSv3（使用指定导出及非特权 AUTH_SYS 身份）。仅 FTP 接入了浏览器。WinRM 提供 HTTPS/NTLM 的 WinRS 命令、标准输入、两个输出流及退出码；输出各保留前 256 KiB，溢出时仍读至结束并返回对应的截断标志，不向浏览器开放任意命令接口。RDP、SMB 和 WinRM 可以使用域凭据。协议依赖和许可证随 `vendor/` 保存；编译使用固定 Go 版本，不在部署主机安装全局软件。

WinRM 的 `run` 使用 WinRS。资源管理使用 `identify/get/put/create/delete/invoke/enumerate/pull/release`；请求的 `Management` 可指定 `URI`、键值 `Selectors`、实例 XML `Payload`、方法 `Method`、分页令牌 `Cursor`。例如对已授权目标执行 `identify` 时传入空的 `Management` 对象；后续 `pull` 和 `release` 使用同一个资源 URI 及服务器返回的令牌。成功或 SOAP fault 返回 `envelope`、HTTP `status` 和 `ok`。只使用经系统根证书验证的 HTTPS，不跟随重定向，不接受自定义寻址头。

本地能力查询只接收 `{"Action":"capabilities"}`，不会连接任何设备。全量部署会以 RDaemon 的真实系统身份检查 socket 属主和权限、发起能力查询，并从当前发行目录加载 RDP 插件核对 FreeRDP 实际版本。

离线 NFSv3 依赖按 ONC RPC 记录标记拼接回复片段（单记录最多 8 MiB），处理验证字段对齐与连接关闭时的延迟回复，并正确拼接 IPv6 主机与端口。更换依赖版本时须保留分段回归。NFS 服务端导出需允许此非特权客户端使用临时源端口。

数据库测试连接沿用短请求入口。数据库标签单独使用仅 RDaemon 可读写的 /run/devicemanage/database-workspace.sock；不同标签之间不共享连接。首帧等待最多 10 秒；控制面每 5 秒复查授权并关闭空闲超过 5 分钟的标签，插件还有 6 分钟无请求保护。正常使用中的标签不受文件操作 15 分钟上限影响。

工作台复用 DBX 的 Kingbase Go Agent；离线包包含固定版本的 `gitea.com/kingbase/gokb`（`29bd62a876c3`）及其许可证。Oracle Thin（go-ora 2.9.0）使用 TCPS，金仓使用 `sslmode=verify-full`，证书须包含登记且获准的目标 IP。Oracle 工作台不跟随监听器重定向，部署时应登记最终服务端点。两者发生断线时均须重新打开标签，不自动换连接继续之前的事务。发布检查以 RDaemon 身份分别握手两个 socket；该检查不连接设备。驱动单测与真实设备验收分开，逐预设状态见 `dbx/coverage.tsv`。

PostgreSQL、openGauss 和金仓的 TLS 连接使用系统 CA 文件 `/etc/ssl/certs/ca-certificates.crt`，不依赖服务用户的主目录。私有 CA 应由系统管理员加入测试机信任库，服务器证书必须匹配获准连接的目标 IP。

DB2 使用 IBM JCC 11.5.9.0（IPLA），Vertica 使用 vertica-jdbc 25.3.0-0（Vertica Client License Agreement）；驱动由管理员从厂商获取，在“系统设置 → 数据库连接”离线导入。7 MiB 限额只应用于此接口，校验清单中的文件长度和 SHA-256 后才可使用。工作台强制 TLS 身份校验；Vertica 禁止 COPY LOCAL 与会话重定向。两个预设均未做真实实例验收。

MySQL 与 MariaDB 两个预设支持浏览表数据、按复合主键和原值修改字段、预览并确认新增列。只有含可比较主键的 InnoDB 普通表允许行编辑，其他兼容预设不继承此能力。DDL 会隐式提交，因此工作台在服务端事务活动时拒绝执行新增列。Linux 上使用 `bash Plugins/ExtraConnection/dbx/jdbc/mariadb-session.sh <发布包的jdbc目录>` 启动临时 MariaDB 实例，验证 TLS、凭据、分页、并发冲突和回滚。这个用例不使用 ADMS 设备，也不替代 MySQL 或 MariaDB 的设备端到端验收。

瀚高使用 DBX 的 HighgoAgent 和随包的 HgdbJdbc 6.2.5，以系统 CA 校验证书；发行包保留驱动 JAR 内 `META-INF/LICENSE` 和内嵌依赖许可。GoldenDB 使用 DBX 的 GoldendbAgent，管理员须离线导入 Connector/J 9.7.0；试连使用 `SELECT 1`，兼容不接受 `COM_PING` 的接入节点。只使用 Classic JDBC、验证服务端证书、禁止客户端文件导入。两者均不跨断线恢复事务。

真实设备验收单在 `dbx/acceptance.json`，一项对应一个预设。使用授权测试设备和绑定凭据从 ADMS 完成登记、实际认证、浏览和执行，以及支持的写入和取消后，登记 `profile`、`driverVersion`、`dbxVersion`、`serverVersion`、40 位 `commit`、留存脱敏报告的 GitLab 作业号 `evidenceJob`、通过步骤 `passed`（`registration`、`authentication`、`browse`、`execute`、适用的 `write`、`cancel`、`pagination`、`cursor_release` 和 `rollback_on_close`）。分页须使用超过单页的数据并核对后续页；提供显式释放的驱动须验证旧游标不再可用；支持事务的驱动须在有未提交写入时关闭工作台，并用独立会话确认未持久化。不得记录密码、地址或查询结果。驱动加载、直接驱动测试、同族实例均不能填入。驱动升级时应重验，或移除该条记录回到未实测。

Redis 工作台提供单键只读命令 TYPE、TTL、PTTL、EXISTS、STRLEN、HLEN、LLEN、SCARD、ZCARD、GETRANGE。分段读取最多 8192 字节，非 UTF-8 片段以 Base64 显示；审计只记录操作阶段，不记录键名及内容。PostgreSQL 表格浏览和行编辑沿用当前标签的事务，编辑器里手写 `BEGIN` 也不会被表格操作提交。

etcd v2 使用 DBX `etcd2-go` 0.1.4 的键节点和条件创建协议，单独于 v3。浏览器只能在已开标签中浏览单层目录、读取值和在当前目录新建键；同名键不覆盖。试连要求根目录拒绝匿名读取（401/403）且允许绑定账户读取；无需读取管理员配置。HTTPS 仅拨登记 IP，验证设备证书，不跟随重定向；单个响应上限为 1 MiB，键值预览上限为 32 KiB，按完整字符截断。目录按键排序，在标签进程内分页，大目录超过响应上限时返回失败；不提供历史版本、租约管理、删除或集群管理。

CouchDB 使用 `/_session` 核验绑定账户身份；指定数据库时只读取该库，否则需允许 `/_all_dbs`。工作台只提供普通单段库名的数据库列表与 Mango 选择器查询，不接受 REST 路径。服务端书签保存在当前标签进程中，前端令牌绑定库和选择器，每次翻页后失效。单个响应上限为 1 MiB，长整数和小数保留原始 JSON 文本。达到行数上限时停止翻页，不能推断库中剩余文档数量。
