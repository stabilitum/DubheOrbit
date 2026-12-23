# ADMS GitLab CI/CD

全量部署在启动服务前安装并单独应用 /etc/tmpfiles.d/adms-ipc.conf。开机时由 systemd-tmpfiles-setup 恢复目录。
systemd 在执行 ExecStartPre 前挂载 ReadWritePaths，因此新增 IPC 目录时须同步维护 .gitlab/systemd/adms-ipc.conf
和服务模板。部署合同检查路径、用户、组和权限是否一致。撤销此变更时仅移除该规则文件，勿删除在用的 socket。

## 目标与边界

本目录使用 GitLab Pipeline Inputs 实现两个流程：破坏性的全量部署可由受审计的 Pipeline API 或 protected `main` 上的 Web UI 手工启动，自动发版可由 Web UI 或 Pipeline API 启动；普通代码 push 不会触发部署：

1. `deploy`：完整克隆主仓指定提交、全量编译、在隔离 staging 组装并封存不可变 Release、经受限激活器原子切换并启动测试机服务。
2. `release`：提取测试机当前完整部署的源码与成果，生成四个 ZIP，自动递增版本并创建 GitLab Release。

所有输入标签使用稳定英文名，`description` 使用中文提示；选项、布尔值、数字类型和正则在创建流水线时由 GitLab 校验。MR 流水线只执行验证，绝不部署、删库或修改测试机运行状态。全量部署流水线在测试机上执行开发阶段的破坏性全新初始化：重置 ADMS 应用数据库、清理 ADMS Redis namespace 和受管部署产物，然后重新执行 schema/seed；不会安装 APT 包、修改 GitLab 项目设置或 Runner 设置。部署会幂等创建受限的 ADMS 进程系统账户，外部 TLS 与项目根目录 `Certs/` 测试 CA 不在清理范围。

Release 封存后，设备权限渲染等 Python 调用使用 `-B` 禁止动态导入生成字节码；受管 unit 写入 staging，不能改变 Release 文件集合。CI 使用临时封存目录同时覆盖未禁用字节码的负向回归和部署调用的正向完整性校验。

## 指定 Runner

MR 的 verify:database 在独立临时集群执行迁移、租户隔离、身份事务与并发、采样分区及执行器集成测试。该作业与后端编译并行，失败时阻断插件门禁。verify:rdaemon 额外检查 iam-benchmark 的编译，浏览器制品和部署构建均使用默认特性。

所有 ADMS 验证、部署与发版作业同时要求以下五个标签：

```text
Linux
NodeJS
GCC
Rust
ADMS-Published
```

当前部署链不依赖独立运维 CLI；ADMS 项目只维护固定 Bash adapter、受限 sudoers 和四个部署阶段脚本。GitLab 使用共享 Shell Runner，项目不注册或修改 Runner。


MR 源分支保持普通功能分支，不为调度验证作业临时创建 protected branch 规则。部署 Job 只接受 protected `main` 上由 Pipeline API 或 Web UI 触发的流水线；验证作业不能进入 root adapter。





Runner 的 Git 作者身份无需配置。源码由 GitLab Runner 以 `GIT_STRATEGY=clone`、`GIT_DEPTH=0`、`GIT_CLEAN_FLAGS=none` 获取，工作区残留由 `verify:workspace-repair` 显式清理；Release Tag 通过 GitLab Releases API 创建，不执行 `git commit` 或 `git push`。

Runner 标签、Git 策略、超时、重试、诊断和 `.ci-logs` 产物只定义在 `.pipeline_input_contract`，不再使用全局 `default`。因此 GitLab 安全策略注入的第三方作业不会误继承 ADMS Shell 作业配置。

### GitLab 安全策略作业边界

多次流水线日志中的 `secret-detection-0`、`semgrep-sast-1`、`gitlab-advanced-sast-1` 和 `dependency-scanning-2` 来源为 GitLab `security_scan_profiles`，不是本仓库定义的作业。日志确认这些作业在 Shell executor 中执行 `/analyzer run`，而 `/analyzer` 只存在于 GitLab 官方分析器容器镜像，因此返回 `127`。

GitLab 19.2 官方文档明确说明：项目本地 `.gitlab-ci.yml` 不能覆盖 Scan Execution Policy，禁用本地 SAST/Secret Detection/Dependency Scanning 的变量也不能阻止策略强制作业。要让这些作业真正成功，GitLab 管理员必须在安全策略 action 的 `tags` 中指定 Docker 或 Kubernetes executor Runner 的专用标签；现有共享 Shell Runner只承担与其当前标签和调度配置匹配的作业，仓库不修改这些设置。

本仓库不会伪造空安全报告、用脚本绕过 `/analyzer`，也不会自行修改 Runner 或安全策略设置。建议新增容器 Runner（例如标签 `GitLab-Security-Analyzer`），再由管理员把四个策略 action 指向该标签；如果部署流水线不应执行这些扫描，则必须在安全策略项目中调整 policy scope 或禁用策略。

## 主机前置条件

Runner 主机必须已安装仓库各模块的构建依赖，以及下列命令：

```text
bash git python3 curl zip unzip sha256sum tar find awk sed grep cmp sg
node npm rustc cargo gcc make pkg-config systemctl
```

版本下限与锁定项：

- Node.js 以 `Web/package.json` 的 `engines.node` 为准；升级使用兼容的 LTS。
- pnpm 由作业根据 `Web/package.json` 的 `packageManager` 准备，无需在宿主机预装。
- CI 使用各自版本清单锁定的 Rust 和 Node LTS。Rust 还须满足 `RDaemon/Cargo.toml` 的最低版本。
- Git 仓库对象格式为 SHA-1

ADMS 作业会在执行脚本前把 `$HOME/.cargo/bin`、`/usr/local/cargo/bin`、`/opt/rust/bin` 以及 `/usr/local/sbin`、`/usr/sbin`、`/sbin` 加入 `PATH`，覆盖 rustup 用户安装、系统共享安装、`/opt` 共享工具链和发行版系统管理工具四种常见布局。Rust、Cargo 与部署所需系统命令必须对 `gitlab-runner` 用户可执行；安装在 `/root/.cargo` 下的工具链不会也不应由 Runner 越权使用。预检、MR 验证和部署构建优先使用版本吻合的宿主工具。缺少组件或版本不匹配时，脚本按 `.gitlab/toolchains/{rust,node}-linux-x64.json` 从官方发行包恢复到作业临时目录。Rust 1.100.1 包含 cargo、rustfmt、Clippy 和标准库，Node 26.13.1 LTS 须满足 Web 的 engines。前端工具按 packageManager 准备 pnpm，按锁文件核对原生包 SHA-512。全量部署在停服清库前完成工具链预检。

浏览器由 `browser-linux-x64.json` 锁定到 Playwright 1.65.1 对应的 Chrome Headless Shell 159.0.8154.6（修订 1255）与 FFmpeg 修订 1013。CI 分别以浏览器、系统库、Rust 和 Node 的版本清单为缓存键，并区分项目、Runner 和受保护引用。新提交会取消同一 MR 的过时验证，释放 Runner。缓存只收录已完成的归档文件，每次使用前核对 SHA-256，再解包到新目录。归档缺失或损坏时重新取得对应文件。Debian 12 amd64 的缺失库和 bubblewrap 由 `browser-debian12-amd64.json` 提供，作业无需刷新 APT 索引。在其他 Linux x64 Runner 上须预装兼容系统库和 bubblewrap。浏览器使用同一流水线验证过的前端制品和五个后端程序，每次重新生成临时数据库、Redis、密钥和浏览器会话。

手动运行 MR 作业 `tooling:refresh-dependencies` 可为 `Web` 生成候选差异 `.ci-logs/dependency-refresh.patch`。DBX 目录校验器按自己的 `package-lock.json` 安装，优先复用 npm 缓存。编译与验收工具的版本变更通过 MR 单独修改清单和摘要。Rust crate 使用已提交的 Cargo.lock。Go vendor、Ansible wheels 和原生插件依赖从仓内校验后构建。

激活阶段需要管理十四个 systemd 服务，但 Runner 不拥有任意 `sudo`、shell、路径、数据库或 `systemctl` 权限。最终部署前，主机管理员必须从合并后的干净 `main` 以 root 运行 `scripts/install/adms-deploy-adapter.sh /absolute/path/Self-Sign.cer`；安装器只安装私有 CA、按提交发布 root-owned 固定 Bash adapter、原子切换稳定 launcher，并将 [`.gitlab/sudoers/adms-deploy`](sudoers/adms-deploy) 经 `visudo -cf` 校验后安装到 `/etc/sudoers.d/adms-deploy`（权限 `0440`、root:root）。安装器不注册、编辑、验证或重启 Runner。该规则只允许 `service-group` 调用五个精确的部署阶段，并只保留逐项列出的非敏感 CI/部署输入；流水线、固定 Bash adapter 和部署脚本均不得自行改写 sudoers。

`deploy:full` 中的预检、构建和激活阶段 通过 `/usr/local/sbin/adms-deploy <phase>` 调用固定 Bash adapter。adapter 验证受控调用者、默认分支、checkout SHA 和阶段 allowlist；构建阶段降权回 Runner，预检和激活阶段保留 root。失败作业的 `after_script` 不请求 root，只保留非特权现场信息。

部署的 HTTPS 回环冒烟默认通过系统 CA 信任库验证站点身份，并校验本次部署生成的公钥；它不能替代用户网络的浏览器访问验收。在与用户相同的网络和 CA 信任配置下，用最终合并提交运行 `bash .gitlab/scripts/check-web-client.sh`，它读取 `deployment.web.host`，检查静态资源、深链、缓存与未登录 WebSocket 拒绝，不会将目标重定向至回环。之后还须用全新浏览器会话完成登录、授权 WebSocket 及业务验收。

客户端探针使用当前检出提交作为期望版本，对照实际 GET 首页中的 `adms-release-commit`。部署后应检出已记录的完整合并 SHA 再运行；旧页、缺标记和不匹配都不能通过。此证据与服务端激活清单分别核对，不替代登录及业务验收。

测试工作站可对 `192.168.40.60` 单次运行 `bash .gitlab/scripts/check-web-client.sh --test-without-ca`。该模式只对脚本发出的无凭据 HTTPS 请求跳过站点证书校验，静态文件、响应头、深链与 WebSocket 的断言不变。工作站默认调用仍验证 CA。部署预检及回环探针仅在 `deployment.web.host` 为 `192.168.40.60` 且 `tlsPolicy: "test-pinned"` 时免验 CA，仍检查站点证书与私钥配对并在请求时固定公钥。其他地址须移除此配置或设为 `system-ca`；此项测试不提供生产 CA 通过的证据。

流水线不再接受可变的 `service_user` 或 `service_group` 输入。全量部署幂等维护 `adms-probe`、`adms-rdaemon`、`adms-gateway`、`adms-guacd`、`adms-storage`、`adms-recordings`、`adms-snmp`、`adms-auth`、`adms-notify`、`adms-idcl`、`adms-snmp-relay` 十一个无登录系统账户及其同名主组；`adms-release-read` 只用于读取不可变 Release，并额外授予当前 `gitlab-runner` 读取已封存制品以执行自动发版，绝不授予运行时配置、数据或 socket。部署根目录由 Runner 所有、组为 `adms-release-read`、权限为 `0750`：运行服务只能遍历已知路径并读取封存 Release，不能列出根目录或读取 `shared/conf.yml`。自动发版 job 通过 `sg adms-release-read` 刷新该单一组身份，不要求重启 Runner，也不改变 UID。`adms-gateway-rdaemon`、`adms-gateway-guacd`、`adms-storage-client`、`adms-rdaemon-snmp`、`adms-auth-client`、`adms-notify-client`、`adms-gateway-web` 只用于明确的 Unix IPC。运行账户没有宽权限共享主组。RDaemon、Gateway、guacd、StorageExecutor、SNMP-Watcher、IdentityExecutor 与 NotificationExecutor 分别使用独立运行目录；Gateway socket 目录只允许 `adms-gateway` 写入，而 Web 服务仅通过 `adms-gateway-web` 连接其 `0660` socket。Gateway→RDaemon、Gateway→StorageExecutor、RDaemon→IdentityExecutor 与受信执行面→NotificationExecutor 都通过内核 `peer_cred` 精确校验受信调用方 UID。执行面静态配置为无符号链接的 `0600` 普通文件，RDaemon 配置归 `adms-rdaemon` 所有，StorageExecutor 配置归 `adms-storage` 所有，IdentityExecutor 配置归 `adms-auth` 所有，NotificationExecutor 配置归 `adms-notify` 所有；SNMP worker 的业务配置是 `adms-snmp` 私有 RuntimeDirectory 中的版本目录，完整写入后仅通过 `current` 符号链接原子切换，RDaemon 不拥有该目录写权限。发布源码副本会剔除 `conf.yml`，执行面无法读取 RDaemon 运行配置。

这些固定系统账户不属于部署产物，全量重置不会删除它们，避免重复部署造成 UID 漂移。需要撤销该身份模型时，先停止并禁用九个 ADMS unit、删除对应 unit 和 runtime 目录，再由运维确认无进程或文件归属依赖后删除相应账户及专用 IPC 组。

### GitLab CA 获取与校验

全量部署的 `deploy:full` 的预检阶段 会先运行固定安装器，由 Runner 账户通过免密 `sudo -n` 调用固定安装器，幂等安装当前提交的 root-owned 固定 Bash adapter。CA 来源按固定顺序选择：已安装的 `/etc/adms/certs/gitlab-ca.crt`、GitLab 为当前 Job 提供的 `CI_SERVER_TLS_CA_FILE`、Git checkout 使用的 `http.sslCAInfo`；只接受可读的绝对路径普通文件且拒绝符号链接，安装器仍以固定 X.509 SHA-256 指纹和 TLS 实连进行最终信任校验。GitLab Shell executor 的 detached checkout 只有在 `HEAD` 精确等于本次 clone 的 `origin/main` 时才能安装；`before_script` 引起的纯可执行位变化会被忽略，任何受保护文件内容变化仍会拒绝。管理员仍可从合并后的干净 `main` 手工运行同一安装器完成主机引导。

`gitlab_ca_file` 已不再作为 Pipeline Input。部署主机管理员通过 adapter 安装器把项目根 `Certs/self-sign.cer` 以 root-owned、非符号链接、不可被组或其他用户写入的普通文件安装到：

```text
/etc/adms/certs/gitlab-ca.crt
```

固定 Bash adapter 和发版脚本均解析 X.509 DER 后强制匹配以下 SHA-256 指纹：

```text
f8622492f643bdc367b78d267c1f89e71acc18b57591855499d6e80fa8755048
```

校验通过后，脚本使用该证书实际验证固定 `CI_SERVER_URL=https://192.168.40.210`。任意一步失败都会在调用 GitLab API 或 root adapter 前停止。该证书同时由 GitLab Runner checkout 和发版作业内的 Git Tag拉取使用；它不会修改 Nginx、ADMS 证书或 GitLab 设置。

证书续期或替换后，固定 SHA-256 必须在独立可信环境中重新核对，并通过主仓代码评审更新；不得仅因为下载地址上的文件发生变化就自动接受新哈希。

## 运行流程

全量部署可由 Python 标准库客户端调用 Pipeline API，或在项目的“构建 → 流水线 → 新建流水线”中选择 protected `main`；自动发版同样可由 Web UI 或 Pipeline API 启动。两种流程都只填写 Inputs，不添加 Pipeline Variables；旧 `ADMS_*`、`RELEASE_*` 变量会被脚本主动拒绝。

### 全量部署

```text
workflow=全量部署
```

GitLab 的 deploy:full 在作业私有目录 .ci-build-$CI_PIPELINE_ID 内构建前端、Rust 服务和插件。预检核对提交、SHA-256、证书和部署目标后才排空网关、停服和重建测试数据。构建失败保留当前服务。重建后将制品移入部署暂存目录，再校验、封存、激活并验收。

整个作业占用 `resource_group=adms-testing-target`。构建暂存目录按流水线 ID 隔离：

```text
/opt/build/.adms-ci/pipelines/<CI_PIPELINE_ID>/
```

激活后的结构：

```text
/opt/build/
  current -> /opt/build/releases/<COMMIT_SHA>-<CI_PIPELINE_ID>
  releases/
    <COMMIT_SHA>-<CI_PIPELINE_ID>/
      activation-manifest.env
      release-files.sha256
  shared/
    conf.yml
    logs/
    runtime/
```

重置时清理受管的 current、releases、兼容链接、.adms-ci、运行时、生成配置、日志和旧服务单元，保留 shared/tls 和外部测试 CA。旧 adms_auth 数据库仅在属主为 adms_auth_owner 时封存并禁止连接。恢复旧库访问须由数据库管理员检查旧库及配套版本后执行 ALTER DATABASE adms_auth ALLOW_CONNECTIONS true。重置后失败可能保持停机，应修复后重新部署。还原旧代码需要通过 MR 回退后再全量部署，无法恢复已清空的测试数据。

`service-group` 仅供受控 Runner 与固定 Bash adapter 调用，常驻运行时账户不得加入。每个 deploy job 只调用 `/usr/local/sbin/adms-deploy <phase>`；该入口只接受五个阶段，不能传入任意 shell、路径、数据库或 systemd unit。

### 自动发版

```text
workflow=自动发版
version_bump=修订版本
release_channel=基础版 Base
allow_same_commit=false
```

发版流程读取 `current/activation-manifest.env` 和 `release-files.sha256`，核对当前链接、提交、流水线、文件数量、清单摘要与逐文件 SHA-256 后，才提取源码、前端、RDaemon 和两个插件。它不会使用本次流水线 HEAD 的编译结果，也不会重新编译。

版本格式：

```text
V<major>.<minor>.<patch>.<YYYYMMDD>_<channel>
```

规则：

- 无历史版本：从 `V1.0.0.<日期>_<阶段>` 开始。
- `major`：主版本加一，副版本和修订版本归零。
- `minor`：副版本加一，修订版本归零。
- `patch`：修订版本加一，默认策略。
- `none`：数字版本不变，仅使用新日期/阶段；由项目经理明确选择。
- 阶段取值：`base`、`alpha`、`beta`、`RC`、`release`。
- 只有 `release` 被标为稳定版本。
- 同一个部署提交已经存在规范版本 Tag 时默认拒绝重复发版；项目经理确认阶段晋级时，可显式设置输入 `allow_same_commit=true`。

版本说明由上一规范版本 Tag 到已部署提交之间的 Git 提交说明确定性生成，分为加入功能、删除功能、修复 Bug、安全更新、其他更新和不兼容变更。该归纳依赖 Conventional Commits 和提交文本，不调用外部 AI 服务。

发布资产名称固定为：

```text
SourceCode.zip
Fronted.zip
Plugins.zip
RDaemon.zip
SHA256SUMS
```

文件先使用 `CI_JOB_TOKEN` 上传到当前项目 GitLab Generic Package Registry，再使用同一官方令牌创建 Tag、Release 和资产链接。每个文件上传后都会回读并核对 SHA-256；上传响应不确定时先回读远端结果，同版本重试也只会复用内容完全一致的远端文件，同名不同内容会立即失败。GitLab 使用对象存储直连而不返回 `X-Checksum-SHA256` 时，脚本会受控下载该远端文件并在本地计算校验值，不会关闭完整性检查。发版版本会写入流水线专属状态文件，作业重试时不会错误地再次递增；如果 Release 创建响应丢失，当前尝试和后续重试都会回读 Tag、提交、资产链接目标和全部远端文件后幂等判定结果。

## Pipeline Inputs

| 英文标签 | 类型/默认值 | 中文提示与防呆约束 |
| --- | --- | --- |
| `workflow` | 选项；`全量部署` | 执行流程；只能选择全量部署或自动发版。 |
| `expected_deploy_sha` | string；默认空 | API 全量部署必须填写通过验收的完整 40 位合并 SHA；`main` 已前移时拒绝建线，作业写入部署输入前再次核对。Web 手动部署可指定，自动发版不使用。 |
| `version_bump` | 条件选项 | 发版时可选修订/副/主版本或仅日期阶段；部署时自动锁定为不适用。 |
| `release_channel` | 条件选项 | 发版阶段；部署时自动锁定为不适用。 |
| `allow_same_commit` | boolean；`false` | 默认阻止同一提交重复发版；该输入**只对自动发版生效**，全量部署传 `true` 会被写入器**显式拒绝**（不再静默改写为 false）。 |
| `deploy_root` | string；`/opt/build` | 只允许 `/opt`、`/srv` 下无 `.`/`..` 路径段的绝对路径。 |
| `config_file` | string；`/opt/build/shared/conf.yml` | 全量部署固定使用该受管路径，并每次用当前提交的 `conf.yml` 覆盖；不兼容旧应用配置。 |
| `backend_port` | number；`18085` | RDaemon 回环健康端口。除 1-65535 范围校验外，`deploy:full` 的预检阶段 还会与 `conf.yml` 的 `backend.server.port` 做**强等值比对**，不一致即 fail-closed（且早于 drain/停服/清库等破坏性动作）。 |
| `require_ready` | boolean；`true` | true 要求 live 和 ready；false 仍然强制 live。 |
| `health_attempts` | number 选项；`12` | 可选 6/12/24 次，防止服务尚在启动时误判失败。 |
| `health_interval_seconds` | number 选项；`5` | 可选 2/5/10 秒，最大等待时间有界。 |
| `service_start_attempts` | number 选项；`2` | 每个 systemd 服务允许 1/2/3 次有界启动尝试。 |
| `release_upload_retries` | number 选项；`3` | Generic Package 瞬时网络错误允许 1/3/5 次重试。 |
| `release_package_name` | string；`adms-release` | 仅允许小写字母、数字、点、下划线和连字符。 |

Inputs 会在 `before_script` 中转换为权限 `0600` 的数据文件。后续脚本按固定键白名单读取，不使用 `source` 执行文件内容，并覆盖同名环境值；任何导出的 `ADMS_*`、`RELEASE_*` 流水线变量都会被拒绝。唯一豁免是 bootstrap 管理员口令的 **GitLab File 变量** `ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE`：它的值是**文件路径**（口令内容在该文件内），无法覆盖任何 Input，sudoers 也只对该名称 `env_keep`。选项型数字、模式组合和外部路径在写入与读取时均按与页面一致的精确集合再次校验，不能通过修改契约文件扩大取值范围。

**输入即合同（不得静默改写）**：写入器不对任何输入做常量覆盖；非法组合必须在写入阶段显式拒绝并给出可读原因（例如全量部署传 `allow_same_commit=true`）。消费侧（`.gitlab/scripts/lib.sh`）会按 `PIPELINE_MODE` 复核同一约束，形成"写入拒绝 + 读取复核"的双层防线。`verify:ci` 对这三项（输入不被覆盖、发版限定 protected 默认分支、健康端口一致性校验早于破坏性动作）均有静态断言。

作业级 `rules:if` 使用字符串 Input 时，必须按 GitLab 官方要求同时引用整个表达式与插值后的字符串，例如 `if: '"$[[ inputs.workflow ]]" == "全量部署"'`；否则中文值插入后会成为非法的裸表达式。`spec:inputs:rules` 在输入定义阶段由 GitLab 单独求值，使用其官方未嵌套引号写法。

Pipeline API 必须使用 `inputs` 对象，而不是 `variables`。实际调用只允许 Python 标准库客户端从受保护、掩码变量读取 PAT；下列 `curl` 仅展示请求合同，不得用于实际交付：

```bash
curl --request POST \
  --header "PRIVATE-TOKEN: <access-token>" \
  --header "Content-Type: application/json" \
  --url "https://192.168.40.210/api/v4/projects/6/pipeline?ref=main" \
  --data '{"inputs":{"workflow":"全量部署","expected_deploy_sha":"<已验收的40位合并SHA>","deploy_root":"/opt/build","require_ready":true}}'
```

全量部署每次重新生成 `shared/conf.yml`。当前项目处于开发阶段，测试机以当前提交的配置为唯一基准，不保留或兼容旧应用配置和旧数据；后续新增配置必须直接修改仓库 `conf.yml`。生产部署不属于本流水线范围，生产环境的 secret、TLS 和外部配置应由独立的生产部署流程注入。

**部署期密钥一律由 preflight 生成**：`ADMS_AUTH_HMAC_SECRET`、`ADMS_AUTH_SESSION_DIGEST_SECRET`、`ADMS_PLAYBACK_TOKEN_SECRET`、两个通知密钥，以及 StorageExecutor（RDaemon/Gateway 两侧）与 SNMP-Executor 的三个 IPC 签名密钥。后三者**不再**要求预置为 CI/CD Variables：`write-inputs.sh` 会拒绝任何导出的 `ADMS_*` 变量，sudoers 的 `env_delete` 也会在 root 阶段剥离 `ADMS_STORAGE_*`/`ADMS_SNMP_*`，因此"用 CI 变量注入"这条通路并不存在；缺失即由 preflight 生成独立强随机值，运维以受控方式预置时则沿用并同样接受独立性与字符集校验。

## 失败处置与可观测性

- 全量部署没有旧版本回退：数据库、Redis namespace 和受管文件删除后不可恢复。失败时服务保持停止，保留本次失败 release 与 Job Log 供定位，修复后必须再次运行全量部署。

- 每个作业的 stdout/stderr 都进入 GitLab Job Log，并同时保存到 `.ci-logs/` Job Artifact，保留 90 天。
- Runner 19.1.1 支持 `FF_TIMESTAMPS=true`，所有 Job Log 行带时间戳。
- 脚本使用 GitLab 官方 `section_start` / `section_end` 标记细分步骤。
- 所有作业结束时都会额外生成有界现场诊断，不读取运行配置内容或秘密变量。
- 所有作业仅在 `runner_system_failure`、`scheduler_failure` 或 `api_failure` 时自动重试一次；脚本失败与超时不重试。构建只写流水线隔离 staging，不影响已清理后的停机状态。
- 激活阶段不备份旧 systemd unit，不执行旧版本回退；root-owned 激活器只接受固定 `activate <受校验清单>` 与 `deactivate` 动作，不接受任意命令、unit、数据库或目标路径；每个固定服务按输入做有界启动重试，健康检查按输入多次探测。
- 切换后任一服务或健康检查失败会输出 journal 与插件日志，停止全部 ADMS 服务，失败 release 保留供诊断。
- 成功后只删除本流水线 staging；旧 release 在 preflight 已清理，本次失败 release 是否保留由诊断流程处理。
- Nginx/TLS 属于外部基础设施；流水线不删除证书或修改其私有密钥。

| 失败位置 | 首选处理 | 备选/最终状态 |
| --- | --- | --- |
| 输入校验 | GitLab 在创建流水线前拒绝 | Runner 不接单，目标机零变更 |
| checkout/预检 | 补齐已安装 Rust 常见路径后检查，并保存工具解析诊断 | 工具仍不存在时失败；目标保持清理后的停机状态 |
| 数据库/Redis/文件清理 | 仅按受限 ADMS 目标执行 | 任一步失败立即停止；不恢复已删除数据 |
| 前端/后端/插件构建 | 安全自动重试一次 | 保留 staging 和日志，目标保持停机 |
| systemd 安装/服务启动 | 有界重试并输出服务日志 | 停止全部 ADMS 服务，保留失败 release |
| live/ready 检查 | 有界重复探测 | 停止全部 ADMS 服务，不回退旧版本 |
| ZIP/版本说明 | 发版前失败 | 不产生 Release，部署成果不变 |
| GitLab CA 校验 | root-owned 固定路径、X.509 SHA-256 指纹与 TLS 实连验证 | 在任何发版 API 写入前失败，已部署成果不变 |
| Package 上传 | 网络重试、上传后 SHA 回读、同 SHA 文件复用 | 无校验头时下载复核；保留已上传文件供同版本重试 |
| Release API 响应不确定 | 流水线状态文件锁定版本 | 重试时回读 Tag、提交、链接目标和资产校验后幂等成功或安全失败 |

### SNMP 凭据与运行时配置边界

SNMP-Watcher 的 SNMPv3 passphrase 由 `adms-snmp` 执行面独占保存。RDaemon 保存设备监控元数据时只通过 `/run/devicemanage/snmp-watcher/executor.sock` 提交新凭据，Executor 使用部署期生成、权限为 `0600` 的 `credential.key` 以 AES-256-GCM 加密后写入 `adms_snmp`；RDaemon 主库不再写入或读取 passphrase。配置下发使用不含凭据的 JSON 快照，Executor 在内存中补齐凭据并通过专用 Unix socket 将一次性快照返回给 worker；含凭据的一次性 worker 配置和凭据明文不落盘。worker、RDaemon 和部署 Runner 均不能读取或写入旧 YAML 配置路径；失败时拒绝生成或切换候选配置。

`adms_snmp` 同时是 runner 配置、OID 库、设备配置、Credential、Monitor Item、样本、Trap、触发规则与状态、告警状态机及动作派发的唯一运行时权威。RDaemon 只通过 `/run/devicemanage/snmp-watcher/executor.sock` 校验和提交配置、转交 worker 增量样本、请求告警评估，再把返回事件写入主库 `alerts` 脱敏 UI 投影并发布 SSE；RDaemon 不持有 `adms_snmp` 连接串或 SNMP Repository。D2-3 已从主库 Schema、API 和代码中物理删除旧 SNMP 权威对象，主库投影不得作为告警重复、恢复、静默、去重或通知领取的输入。

## 官方 GitLab 依据

- [CI/CD YAML syntax reference](https://docs.gitlab.com/ci/yaml/)
- [CI/CD inputs](https://docs.gitlab.com/ci/inputs/)
- [Pipelines API inputs](https://docs.gitlab.com/api/pipelines/#create-a-new-pipeline)
- [Jobs API current job](https://docs.gitlab.com/api/jobs/#get-job-tokens-job)
- [Control jobs that a runner can run](https://docs.gitlab.com/ci/runners/configure_runners/#control-jobs-that-a-runner-can-run)
- [Resource groups](https://docs.gitlab.com/ci/resource_groups/)
- [Job log sections](https://docs.gitlab.com/ci/jobs/job_logs/#custom-collapsible-sections)
- [Job artifacts](https://docs.gitlab.com/ci/jobs/job_artifacts/)
- [Generic packages](https://docs.gitlab.com/user/packages/generic_packages/)
- [Releases API](https://docs.gitlab.com/api/releases/)
- [Scan execution policies](https://docs.gitlab.com/user/application_security/policies/scan_execution_policies/)

## 远程剪贴板与画布光标

交互会话通过 Guacamole clipboard/blob/end 流双向同步纯文本（RDP、SSH、Telnet、VNC 共用前端桥接），
单次最多 256 KiB UTF-8；不传输图片或文件，不主动读取后台系统剪贴板，不记录文本内容。
本机 Ctrl/Cmd+V 或 Shift+Insert 先发送文本再触发远端粘贴；SSH/Telnet 使用 Ctrl+Shift+V，桌面协议使用 Ctrl+V。
终端选中文本、桌面应用复制后，远端文本自动写入系统剪贴板；浏览器权限、窗口焦点或 HTTPS 限制阻止写入时，
使用工具栏“剪贴板”面板显式复制或粘贴，文本框也支持手动选择复制。全屏模式下该面板仍位于全屏容器内。
回放不绑定系统剪贴板，断开/重连会清空会话缓存并移除监听。只有可交互的远程画布隐藏本机光标，
保留远端软件光标，工具栏、遮罩及剪贴板面板继续显示本机光标。
MR 前端验证覆盖真实 ArrayBufferReader/ArrayBufferWriter Unicode 分块、空文本、字节上限、权限拒绝、并发流和销毁隔离。
双向使用标准 TextEncoder/TextDecoder UTF-8，避免 guacamole-common-js 1.5.0 字符串编解码器破坏 emoji。
实际 RDP/SSH 剪贴板与浏览器权限效果仍需在测试机连接目标后人工验收。

终端无需先打开面板：键盘粘贴使用原生 paste 事件中本机最新纯文本，右/中键粘贴通过 Clipboard API
即时读取系统文本；远端选中文本仍直接写系统剪贴板。任何包含 CR、LF 或 Unicode 行分隔符的粘贴先在面板确认，
取消不发送。显式点击面板“粘贴到远程”即确认当前文本；面板打开期间远端更新不会覆盖待确认内容。
浏览器限制读取权限时打开空白后备面板供手动粘贴，不回退到远端旧缓存；回放和断线不读写剪贴板。

## recordingsManager V2 媒体执行面

`Plugins/recordingsManager/` 已从 storageExecutor 提取为平级插件，含 `src/`、`config/`、`scripts/`、
`vendor/`；Cargo 暂复用 RDaemon 的锁定依赖，以 `recordings-manager` 独立二进制构建。
`--check` 保留依赖检查，`--serve` 由独立 systemd 服务运行，通过私有 control、Tap 与存储 socket 工作。
Gateway 独立写入权威 raw；Tap 只作非阻塞加速，已封存块经过持久摘要核对后才可使用，否则补读 raw。
StorageExecutor 启动与健康检查不再实例化录像工作池，职责仅保留加密存储及密文副本。

`conf.yml` 的顶层 `recordingsManager.maxThreads` 默认 8（允许 1–8），是模块计算工作线程预算，
`maxQueuedJobs` 默认 64（允许 1–1024）。`scripts/render-config.py` 严格读取受管 YAML 子集，
拒绝缺项、重复键、未知键和非法类型；preflight 校验预算，打包写入 Release 的
`Plugins/recordingsManager/config/framework.json`，`RECORDINGS_MANAGER_CONFIG` 指定探针消费的最终文件。
独立有界队列满时拒绝任务，不阻塞 IPC runtime。既有 StorageExecutor Tokio/复制工作线程不属于新模块。
解析、渲染及编码器内部线程共享预算；当前共享解析份额为 1，每媒体任务预留 4，默认只准入一个媒体任务。
两个并发媒体任务的合成容量检查单独记录速度、RSS、CPU 与进程线程数，不代表默认承载承诺。

内置官方 FFmpeg 8.0.3 源码及签名，首次纳入时通过官方发布密钥验签；`vendor/manifest.json` 固定 SHA-256，
CI 在隔离构建目录生成 FFmpeg/FFprobe，随不可变 Release 发布。静态链接 FFmpeg 自身库，系统 libc 等仍由主机提供。
禁用外部自动探测、网络及 GPL/nonfree 扩展，锁定 OpenH264 与 nv-codec-headers 来源和摘要；
输出 H.264/fMP4，不使用 libx264。NVENC/QSV/VAAPI 候选必须通过真实编码探针；无设备只能记为未验证。
`hardwareDevice` 与 `deviceAllowlist` 显式管理硬件权限，默认 DevicePolicy=closed，不开放整个 `/dev` 或自动安装驱动。
已查阅 [官方安全公告](https://ffmpeg.org/security.html)，8.0.3 包含其维护分支安全修复；这不等同于无漏洞承诺。
部署阶段不安装系统包，不依赖系统 FFmpeg，不自动下载依赖；Linux 以 systemd 工作目录解析内置工具路径。
其他环境须先使用同一脚本构建依赖并通过配置指定合法工具路径；只将测试机纳入本次全量重置范围。

激活期通过现有受限部署 adapter 降权为 CI 操作员，运行独立 `recordings-manager --check`，
检查 phase=framework、线程及队列预算，不读取 StorageExecutor 配置、媒体或密钥。
服务启动另执行真实绘制与编码短样本，成功后才发送签名心跳。部署 `smoke recordings` 经反向代理检查
`/healthz/ready` 的 `recordings_manager=ready`。CI 另验证临时数据库、恢复快照、真实解码时间线与容量，
这些检查仍不能替代真实 SSH/Telnet/RDP/VNC 录像及浏览器验收。

插件目录统一为 `identityExecutor`、`baseConnection`、`idclExecutor`、`notificationExecutor`、
`recordingsManager`、`snmpWatcher`、`storageExecutor`。Cargo、systemd ExecStart、CI、SQL 引用及制品组装均使用新路径。
已有二进制名、systemd unit、Linux UID、socket、数据库和 API 协议 ID 保持现有合同，目录迁移不触发身份或数据迁移。
V2 为破坏性升级，部署前清理既有测试数据，不保留旧 raw、浏览器回放或前端转码入口。首版只部署测试机。
raw/context 默认 7 天、视频 30 天、审计正文 7 天、审计元数据 90 天、导出 24 小时；读取不自动续期。
详细实现状态见插件 README 与 MR !194；验收结果以对应提交的 GitLab CI 和实际部署记录为准。

## 认证部署门禁

预检在安装 IdentityExecutor 配置前比较最终 runtime YAML 与执行器 JSON 的 HMAC 和 session digest 密钥；采用固定受管 YAML 格式的严格字段读取，不安装额外 YAML 依赖，失败不输出密钥。`deploy:full` 的 JWE 探针使用 WebCrypto 构造密文，公钥获取与登录请求复用就绪探针的 curl 证书校验，仅接受预期的 JSON 401，随后通过反向代理检查 `/healthz/ready` 必须返回 200 且 `identity_executor=ready`。JWE 探针的假验证码业务拒绝只证明解密成功，真实登录仍需单独验收。

## SNMP 审计 relay 与 SSH 公钥门禁

relay 的 Linux 身份为 `adms-snmp-relay`，PostgreSQL 身份为 `adms_snmp_relay`，不能混用。
PostgreSQL 角色属于整个集群，因此两个数据库初始化器和服务共用 `shared/.snmp-audit-relay-db-password`，
文件为 `0600` 且仅 relay 身份可读。旧版两个密码文件不再被读取；新凭据只在部署期生成，运行态不会修复或迁移数据库。
双库显式授予 CONNECT；主库仅授权 inbox 登记和 `audit.append_audit_event_v2`，SNMP 库仅授权三个 outbox 函数，不授予业务表权限。
`deploy:full` 的冒烟阶段 以 relay 身份读取已安装 unit 的最终配置，执行 `snmp-audit-relay --check`；
双库密码认证、角色身份、schema USAGE、函数 EXECUTE 或表权限隔离不满足时阻断部署，不领取事件、不写入审计。

SSH 单条预登记公钥也决定握手的主机密钥算法，避免发现 Ed25519 公钥后却由 libssh2 默认协商 ECDSA/RSA 公钥。
握手后仍必须比对完整公钥；RSA 使用 SHA-2 签名，算法不可用、密钥变化或公钥不符均拒绝连接。
旧版 libssh2 若不支持 RSA SHA-2，会明确拒绝该算法而不回退 SHA-1；应使用已确认的 Ed25519/ECDSA 公钥或升级基础库。
MR 验证启动临时多密钥 SSH 服务，走生产会话创建代码验证三类算法及错误密钥拒绝；
另在独立临时 PostgreSQL 集群执行真实 relay 授权块、双库密码认证和 outbox→主库审计投递测试。
测试不触碰运行数据库或设备；生产安装同样遵守凭据与 pinning 合同，全量重置流程仅用于测试机。

`verify:tenant-boundaries` 与部署共用 Rust 版本锁。修改 Node/Rust 版本清单、下载实现或工具链脚本时，`verify:toolchain-bootstrap` 从空 HOME 和空安装目录验证官方发行包，执行最小离线 Rust 编译、格式与 Clippy 检查。普通 Web 包变更只触发常规依赖安装和质量门禁。
