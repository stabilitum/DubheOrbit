# recordingsManager 独立插件

recordingsManager 是独立媒体执行面，负责 Guacamole 原始流解析、审计正文提取、服务端绘制、
H.264/fMP4 分段生成和流式导出。StorageExecutor 负责加密持久化，RDaemon 负责权限与任务租约。
Gateway 单一下游录像入口、二进制持久写入、零水位 ACK 与子进程诊断见 `INGEST-V3.md`。
本版本由 recordingsManager 统一接收并持久化 raw，旧 Gateway 直写及 ART2 旁路合同已移除。
本轮期限、重试、Tap 与诊断合同及逐项核验见 `LIFECYCLE-AUDIT.md`。计算预算硬上限 8；
剪贴板正文及元数据默认 365 天，其他内容正文和元数据继续采用原分层策略。
当前分支仍为开发稿，未通过完整渲染、故障注入及容量验收，不得据此宣称已可上线。

## 当前入口与边界

- Cargo 入口：`RDaemon/Cargo.toml` 的 `recordings-manager`，源码 `src/main.rs`。
- 本地默认配置：`config/framework.json`；运维可用 `RECORDINGS_MANAGER_CONFIG` 指向最终配置。
- `--check` 检查依赖后退出；`--serve` 使用私有控制/Tap socket 常驻，功能受 `policy.enabled` 控制。
- 顶层 `conf.yml: recordingsManager` 经 `scripts/render-config.py` 校验并在打包时生成 Release 内配置；测试机发布配置启用 V2，独立开发框架配置默认关闭。
- 8 是默认计算线程预算，64 是默认任务描述符预算。Linux 两并发 720p/15fps 合成采样中每媒体任务峰值 7 个进程线程，调度预留 7，加共享解析 1 后默认只准入 1 个媒体任务；此数据不代表真实协议容量或硬件编码验收。
- `scripts/build.sh` 只从 `vendor/manifest.json` 锁定的源码构建内置工具；保留签名与 LGPL 许可。
- FFmpeg 禁用 GPL/nonfree，使用 OpenH264 软件编码并保留 NVENC/QSV/VAAPI 构建路径；无对应设备时硬件分支只能报告未验证。
- 内置 FFmpeg 8.0.3 同时禁用外部 x86 汇编和内联汇编，避免仅禁用前者时 MMX 滤波器初始化与 C 平面输出布局不一致造成紫绿横条。renderer 继续按行输出固定尺寸 BGRA，不改变 Cairo 的像素合同。CI 先验证原始 BGRA，再检查默认/C 路径/显式双线性转换的 I420 色度，最后核对动态 resize 的整段编码解码颜色；更改像素格式不能替代这些门禁。
- raw V2 使用显式来源帧序号，不支持旧封装；浏览器使用标准视频播放器，无 Guacamole 回放或前端转码兼容层。
- 管理对象目录与媒体清单分页读取；正文、帧和完整导出均不落明文临时文件。
- 迁移仅由部署脚本执行，应用运行期不执行 DDL；存储写能力续租不延长对象保留期。
- 启用后以受签名控制面心跳参与 Readiness，SIGTERM 尽力归还有效租约；过期或删除来源不能复活。
- 立即导出请求推进整片生成，视频完整前不领取拼接作业；媒体 codec 从实际 AVC 初始化段读取。
- CI 新增两并发绘制合同样本、尺寸变化、颜色、时长及不支持指令拒绝检查；此项不能替代真实会话验收。
- 旧 WebSocket 兼容响应及代理规则已移除，只保留 `/ws/connection` 数据面。
- `auto` 策略下硬件编码失败创建新的 OpenH264 generation，取消旧媒体任务，保留旧已提交媒体等待切换。
- 审计元数据独立保存固定到期日，不包含正文；到期维护和对象删除使用有界持久任务。
- 导出期限从存储封存时刻起算，过期导出可以显式重建；观看和任务续租均不延长已发布对象期限。
- 安全握手上下文作为 raw 的首个 `Context` 帧加密保存，与来源同生命周期；只保存参数名、协议、画布、代次和 ready 标识，拒绝任意参数值。
- 内容审计弹窗自动按页加载，页内文本经一次录像级短时授权显示；单事件查看、复制和下载仍消费各自用途授权并记录访问审计。页内最多解密四个批次、返回 1 MiB 文本；达到任一上限时，下一页从最后实际显示的事件之后继续。SSH/Telnet 仅在提交非空输入行时产生一条命令候选；服务器回显、命令输出和单个按键不产生该事件。
- 回放支持 `transfer` 的 16 种像素运算，包括同层重叠传输；H.264 码流和 MP4 容器均声明同一颜色范围与传递函数。
- Guacamole `file/blob/end` 流可捕获单个不超过 500 MiB 的完整文件并加密保存，下载返回原始字节；超限、截断和不支持的文件交互仅保存元数据，不能冒充完整文件。不覆盖尚未通过此流传输的所有文件系统操作。
- 播放器重新加载已淘汰的历史分段，编码代次变化时重建 MSE，不混用初始化段；未生成位置仍显示准备状态。
- 播放授权在主会话、归属和权限仍有效时延续短票据，绝对上限由 `policy.playbackGrantSeconds` 管理，默认 7200 秒；到期须重新授权，所有对象期限保持固定。
- Tap 缓存只在来源块封存后可读，并与 StorageExecutor 的持久分块 SHA-256 核对；来源代次、断线缺口及消费者游标分别持久化。
- 内容审计与删除使用独立 IAM 功能权限，正文不依赖视频票据；录像级 tombstone 阻断没有 generation 的已删除录像被重新入队。
- 审计解析按最多 64 个来源块或 5 秒让出调度，完整解析状态加密封存后恢复；该快照不包含视频绘制状态，不承诺未生成区间即时跳转。
- 视频续转重放来源以重建画布，仅编码未发布区间，并平移 fMP4 的时间与片段序号。
- `conf.yml` 保留期用于初始化默认策略；运行时以存储设置中的各 namespace 默认策略为准，可选择 1–36500 天或长期保留。修改策略不追溯延长既有对象。
- 安全上下文属于 raw 首帧，修改 `recording_raw-default` 或 `recording_context-default` 的期限会同步另一项；控制面以存储对象的实际到期时间决定补读截止。checkpoint 到期不晚于 raw，活跃会话快照按开始时间计算。
- renderer 失败时只记录固定 opcode 原因码，不记录参数、图像或原始流；区分绘制字段的 int32 和 `sync`/`mouse` 的 int64 毫秒时间戳，鼠标只更新位置，媒体时间以服务端 sync 为准。文件和剪贴板等非图像流与同连接图像流按编号区分；WebP 解码为 Cairo 的预乘 alpha，编码时把全范围桌面 BGRA 显式转换成有限范围 BT.709 YUV，并在 H.264 SPS 和 MP4 中一致标明有限范围与 sRGB 传递特性。未形成绘制后同步帧或不足一秒的连接不发布为可看录像，失败审计仍保留。
- renderer 在 512 MiB 地址空间及禁用 core 的边界内，限制单幅像素 64 MiB、图层/帧/光标缓冲峰值合计 192 MiB、单图像流 16 MiB、图像流缓存合计 32 MiB。轴长仍最多 16384，但两轴乘积同时受限；超限会使媒体任务明确失败，不截断为完整录像。动态 resize、自动扩容及 flatten 传播分配/Cairo 错误，图层父子关系禁止成环；JPEG 在创建解码器前设置错误恢复，PNG/JPEG/WebP 在像素分配前检查尺寸，blob 严格校验 Base64。子进程诊断仅映射 `RENDERER_BUFFER_*`、`RENDERER_IMAGE_*`、`RENDERER_LAYER_*`、`RENDERER_CAIRO_FAILED` 等原因码，保留退出状态兜底，禁止记录图像正文或开启明文 core。
- buffer 像素通过 Cairo surface user data 管理生命周期；即使图案仍持有旧 surface，像素也保持有效并继续计入预算，最后一个引用释放时才回收。绘制完成后主动释放临时 source 图案，避免无用引用挤占预算。
- 显式来源保留通过 `POST /api/v1/remote/recordings/{recordingId}/hold`，使用管理权限和 `remote.recording.hold:{recordingId}` 交互授权，提交 `untilMs` 与 `authorizationToken`。只受理本人已结束且至少还有一分钟有效期的来源，最长保留到请求后 30 天；先审计并持久排队，存储应用后才延长控制面期限。播放、下载和任务重试均不会调用此接口。
- 部署 readiness 要求真实绘制、编码、fMP4 边界启动探针及受签名心跳全部通过；完整会话持久化、播放体验和硬件能力仍需各自验收，不由心跳代替。
- 媒体启动探针使用 JPEG 解码和四条灰阶合成画面，并在编码进程退出后解码一帧 I420，逐行检查亮度及全部色度样本；可生成 fMP4 但颜色异常时以 `MEDIA_PROBE_COLOR_INVALID` 拒绝就绪。合成编码产物仅存内存且上限 2 MiB，解码输出上限为单帧加一个检测字节，沿用 10 秒总超时，不读取用户录像。
- `hardwareDevice` 为 JSON 字符串或 null，`deviceAllowlist` 为 JSON 数组；两者放在 policy 前。VAAPI/QSV 的 render 设备必须显式列入白名单；NVENC 按实际驱动列出 `/dev/nvidia0`、`/dev/nvidiactl`、`/dev/nvidia-uvm` 等具体设备。安装前核对字符设备及 video/render 组，默认 DevicePolicy=closed，不自动安装驱动或授予 root 组。
- 编码回退只替换媒体代次，单一来源解析任务与审计覆盖状态继续保留。Gateway 崩溃且已封存的来源会自动补登；未封存且写入已终止的来源明确标为 SOURCE_INCOMPLETE，保留已提取审计的部分覆盖，不能冒充完整录像。
- 播放清单显式返回 sourceExpired；原件到期后仍可播放保留期内的完整视频或现有部分预览，界面标明无法重新生成，部分覆盖不能显示为全片完成。

完整方案在工作区 Wiki：`ADMS-V1.wiki/05-design/RecordingsManager-Architecture-Design.md`。
开发通过 MR !194 和 Linux CI 验证；本地不运行测试、格式化或构建。完整实现和验收通过后仅部署测试机。

FileExchanger 文件审计跟随每个会话的 `filesystem` 对象，识别上传 `put`、下载 `body` 和主动下发的 `file`。目录索引不作为文件。观察到失败 ACK、未闭合或超过采集预算的流没有可下载正文；单文件正文上限为 500 MiB。采集器以 512 KiB 为目标分块保存加密正文，在途文件流共用 2 MiB 缓冲预算。记录描述协议传输，不能证明 Windows 内部复制或最终粘贴位置。
