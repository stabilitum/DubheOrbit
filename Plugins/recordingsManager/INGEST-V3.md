# 录像入口 V3 与故障诊断

## 核验结论

旧 Gateway 正常路径先写入并封存上下文，再发送 Tap 握手，通常从 1/1 开始，不能判为
“首连必然失败”。但 manager、控制面和数据库游标都拒绝 0/0，确有零起点合同缺口。
旧 Gateway 在转发循环内等待 Renew/Append 和存储 IPC，慢磁盘会阻塞同一会话的实时转发。
`MEDIA_BROKEN_PIPE` 仅能说明匿名管道写端失去读者，不能独立证明 renderer 或 FFmpeg 的具体根因。

## 新数据流与权限

浏览器 ↔ Gateway ↔ guacd；Gateway → recordingsManager → StorageExecutor。
Gateway 不再连接存储 socket、持有存储 HMAC 或加入存储调用组。RDaemon 创建受限 raw
操作，写 capability 仅经受 SO_PEERCRED 保护的录像入口传给 manager，不写入日志、数据库或浏览器。
StorageExecutor 仅允许 manager 写 raw/context/派生 namespace；RDaemon 保留创建、授权和中止能力。

Gateway 实时循环优先转发，随后有界投递共享 Bytes，短时拥塞等待空间。二进制消息共享引用，guacd
读缓冲只复制一次成为 Bytes；独立异步 writer 再组装 ARV2，不在实时循环中做 raw 编码或存储 IO。
没有宣称内核零拷贝：从来源片段组装 raw、AES-GCM 加密及派生缓存仍有必要复制。

## 有界入口与持久回执

- ART3 SessionStart 必须从 `nextChunk=0,nextFrame=0` 开始，携带经过白名单校验的上下文。
- Gateway 组帧不超过 64 KiB，完整 raw 块不超过 128 KiB；跨块 Guacamole 指令由增量解析器重组。
- 权威入口每会话默认 5 MiB、全局 64 MiB，覆盖排队来源、消费包与 raw 组帧缓冲；队列最多 1024 项。
  manager 同时接入上限 128。预算满最多等待 5 秒，另一方向继续轮询，不丢 raw；两方向待入队包最多另占 1 MiB 与 8 KiB。
- 每个 raw 块必须包含完整 ARV2 帧；第一帧为与握手一致的安全上下文，来源编号连续。
- Gateway 独立 writer 等待 manager ACK；manager 通过持久连接等待存储 ACK。
  ACK 只发生在 AES-GCM 密文文件及目录同步、raw 水位和分块数据库事务提交后。
- manager 的派生缓存、控制面水位通知为独立可降级路径：通知使用覆盖式单槽队列，缓存失败
  改用已持久 raw 补读。它们失败不阻塞 raw。权威录像入口失败则必须关闭远控会话。
- 空闲连接每秒心跳；能力续租不延长对象保留期。IO 操作 5 秒超时，存储与入口空闲 15 秒超时。
- 正常结束在停止转发后排空队列，再等待最终封存 ACK；控制面额外检查 InspectSealed。
  短时队列满等待恢复；持续背压超时、失联或 ACK 错误结束远控并标记失败，不将尚未确认的结果发布为完整录像。
- Gateway 不重连并猜测未确认写入位置；断线的未封存来源失败，已持久数据保留用于审计。
  已持久 raw 的派生消费者仍可恢复，不允许跳过未持久来源缺口。

## 存储二进制线路

manager 使用现有 HMAC 时间窗/nonce 信封发送 `open_raw_stream`，并核验存储进程 UID。
StorageExecutor 核验 manager UID、HMAC、nonce、能力 namespace 和单 writer 约束后转入二进制循环。
每帧固定头 20 字节：`RSA3 | kind:u8 | reserved:3 | sequence:u64be | length:u32be`。
kind 为 APPEND、HEARTBEAT、COMPLETE、FAIL；只有 APPEND 可带 1–131072 字节正文。
回执固定 20 字节：`RAK3 | nextChunk:u64be | nextFrame:u64be`。未知版本、保留字节、长度、
序号和回执均严格拒绝。raw 不再接受 JSON/Base64 Append，其他 namespace 保持原管理线路。
连接建立不自动重置已有操作；若不是从第一块开始，首次 Append 会因存储序号不匹配而失败。

## 媒体诊断

renderer 与 encoder 的 stderr 持续排空，仅保留 8 KiB 内存尾部并转换固定原因码。
PREVIEW 无论管道成功还是失败都回收两个子进程，等待诊断结果，并记录
`job_id/generation_id/component/reason_code/exit_code/signal`。原始 stderr、正文、凭据和参数不输出。
明确的 renderer 参数/指令错误、编码器不存在/设备失败优先写入任务 error_code；没有可确认
子进程原因时继续保留 MEDIA_BROKEN_PIPE 等 I/O 分类，避免用猜测覆盖证据。

## 验证与发布

只在 Linux GitLab CI 执行现有验证入口。覆盖零水位与首块提交、分帧大指令、队列满、消费者退出、
ACK 超时和最终封存回执；隔离 PostgreSQL 集成测试使用受限运行角色验证连续加密写入、
验签及 nonce、错误序号、断线失败与已提交数据。现有媒体渲染/编码样本和前端门禁继续执行。

本次为破坏性内部协议升级，不提供 ART2 或 Gateway 直写兼容。部署须同时更新 Gateway、
manager、StorageExecutor、控制面、配置和数据库初始化合同；仅修改代码不能更新正在运行的服务。
回退必须成套恢复旧组件和配置。全量测试部署会按既有合同重建测试库，不能靠版本回退恢复已清理数据。
真实动态分辨率、SSH/RDP/VNC/Telnet 录像和多用户容量仍需真实会话验收，CI 合成样本不代替此项。

入口预算使用独立 ingestSessionBytes/ingestGlobalBytes/ingestQueuePackets/ingestBackpressureMs 配置，
经 RDaemon 控制响应下发并校验；tapSessionBytes 仍为可降级缓存预算。变更预算需成套重启。
零字节握手 EOF 视为连接探针；截断帧与超时保持错误，不能吞掉所有 handshake_read。
