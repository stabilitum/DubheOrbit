# 贡献指南（CONTRIBUTING）

欢迎为 ADMS-V1 / AuroraDeviceManage 贡献代码。本文件定义仓库边界、分支协作、提交信息、验证和 Merge Request（MR）要求。
交流、提交正文、代码注释和项目文档使用中文；代码标识符、命令、协议字段和第三方 API 名称保持原文。

## 1. 仓库边界

- **代码主仓**：`adms-v1/`，远端 `https://192.168.40.210/adms/v1.git`，默认分支为 `main`。
- **Wiki 仓**：独立仓 `https://192.168.40.210/adms/v1.wiki.git`，保存架构、规划、部署和模块设计文档。
- 主仓只跟踪白名单 Markdown：`README.md`、`CONTRIBUTING.md`、`Web/README.md`、`.gitlab/README.md`。这些文件随代码分支和 MR 提交；其他文档进入 Wiki 仓。
- 后端位于 `RDaemon/`，前端位于 `Web/`，插件位于 `Plugins/`；插件及 Unix IPC、SSH、guacd 等真实链路必须在 Linux 环境验证。

不要把代码、证书、构建产物或运行时文件提交到 Wiki 仓，也不要把应进入 Wiki 的规划文档绕过 `.gitignore` 强制提交到代码主仓。

## 2. 分支与协作流程

代码主仓禁止直推 `main`。每次工作从最新远端 `main` 创建单一目标的功能分支：

```powershell
git fetch --all --prune
git switch -c <type>/<short-description> origin/main
```

分支前缀与提交 type 保持一致，常用形式如下：

- `feat/<short-description>`：新增用户可见能力；
- `fix/<short-description>`：修复缺陷；
- `refactor/<short-description>`：不改变外部行为的结构调整；
- `docs/<short-description>`：主仓白名单文档更新；
- `test/<short-description>`、`ci/<short-description>`、`chore/<short-description>`：对应专项维护。

分支名称使用小写英文和连字符，描述实际目标，不使用个人姓名、日期、`temp`、`new` 或 `final`。完成后推送功能分支并创建 target 为 `main` 的 MR；普通分支 push 不触发验证流水线，MR 创建或更新后才触发 verify gate。

Wiki 仓的纯文档更新可直接推送其 `main`，但仍应先同步远端并保持提交原子。

## 3. 提交规范

### 3.1 提交头

提交头遵循 Conventional Commits 1.0.0。每个提交都必须使用由小写名词构成的 type，并紧接英文半角冒号和一个空格：

```text
<type>: <中文摘要>
<type>(<scope>): <中文摘要>
<type>(<scope>)!: <中文摘要>
```

- `<scope>` 是可选的名词字段，必须使用圆括号；能够明确模块时应填写，例如 `iam`、`snmp`、`terminal`、`web`、`rdaemon`、`plugins`、`security`、`ci`、`deps`、`docs`。
- `!` 是可选标记，必须紧接在 scope（若有）之后、冒号之前，仅用于破坏性变更。
- 摘要使用简洁的中文动宾短语，描述可验证的结果；不加句号，建议不超过 72 个字符。
- 禁止使用“更新代码”“修复问题”“调整逻辑”“同步一下”等无法识别实际变更的摘要。

允许的 type：

| type | 使用场景 |
| --- | --- |
| `feat` | 新增用户、管理员或外部调用方可感知的能力 |
| `fix` | 修复错误行为、异常、回归或安全缺陷 |
| `refactor` | 不改变外部行为的内部重构 |
| `perf` | 可验证的性能改进 |
| `test` | 仅新增或修正测试与测试工具 |
| `docs` | 仅修改文档 |
| `build` | 构建系统、依赖或产物组装变更 |
| `ci` | GitLab CI、Runner 校验和部署/发版脚本变更 |
| `chore` | 不属于上述类别的仓库维护 |
| `revert` | 回滚既有提交，并在正文说明被回滚的提交 |

不要用 `chore` 掩盖真实的 `feat`、`fix`、`refactor` 或 `ci` 变更。格式化代码且不改变行为时，可使用 `style`，但不得与功能修改混在同一提交中。

按照规范，`feat` 对应 SemVer 的 MINOR，`fix` 对应 PATCH；任何 type 只要标记了破坏性变更，就对应 MAJOR。其他 type 本身不隐含版本影响。仓库统一使用小写 type；工具虽然可以不区分 type 大小写，但提交信息不得混用大小写。

### 3.2 正文与页脚

简单且无歧义的改动可以只有提交头。其他提交应在空行后使用中文正文说明：

1. 为什么需要修改；
2. 修改了哪些行为或边界；
3. 风险、兼容性或回滚注意事项；
4. 实际执行了哪些验证，未执行的验证及原因。

正文结束后可以添加一行或多行脚注。每个脚注必须采用 Git trailer 形式：令牌后接 `: ` 或 ` #`，令牌中的单词使用 `-` 连接；`BREAKING CHANGE` 是唯一允许带空格的特殊令牌。以下页脚只在事实成立时使用：

```text
BREAKING CHANGE: <不兼容影响、迁移要求和回滚方式>
Closes: #123
Refs: #123
Reviewed-by: <实际审阅者>
```

涉及 API、配置键、数据库结构、权限、安全边界、部署输入或持久化格式的不兼容修改，必须在提交头使用 `!` 或在脚注使用大写的 `BREAKING CHANGE:` 标记；仓库推荐同时使用两者，并在摘要或正文解释影响。`BREAKING-CHANGE:` 可作为同义脚注令牌。不要虚构 Issue、审阅者、测试结果或工具执行记录。

正文和脚注都必须与提交头之间保留一个空行；脚注值可以跨多行，直到下一个合法脚注令牌出现。`Closes`、`Refs`、`Reviewed-by` 等令牌只在对应事实存在时填写。

### 3.3 原子提交

一个提交只解决一个完整问题，并且在该提交处应尽可能保持可构建、可测试、可回滚：

- 行为修改与其必要测试、迁移脚本、配置和白名单文档可以放在同一提交；
- 与目标无关的格式化、重命名、依赖升级和死代码清理应拆分；
- 纯重构与用户可见行为变更原则上分开提交；
- 依赖升级必须同时提交对应 lockfile，并说明升级原因和兼容性验证；
- 不提交构建产物、运行时数据、日志、真实凭据、生产证书私钥或本地调试脚本；
- 测试 CA 由项目根目录 `Certs/` 统一管理，不属于代码主仓跟踪范围；与其配套的私钥不得进入 Git；
- MR 前整理 `WIP`、`fixup!`、`squash!` 和“补漏”提交，未经协作者确认不得重写共享远端分支历史。
- 如果采用 GitLab squash merge，MR 合并产生的最终提交仍必须符合本节格式；维护者可以在合并前整理提交历史，但不得改变已发布版本的历史。

示例：

```text
fix(iam): 拒绝空白角色名称

在 DTO 边界统一执行 trim 和非空校验，避免创建仅包含空白字符的角色。
补充空字符串、纯空白和正常名称的回归测试。

Verified: GitLab verify:rdaemon 流水线
```

```text
feat(config)!: 拆分会话与操作令牌密钥

BREAKING CHANGE: 生产环境必须分别配置 sessionSecret 和 opTokenSecret；旧的共享 secret 不再接受。
```

不合格示例：

```text
fix: 修复问题
chore: 更新代码
feat: 最终版本
```

## 4. 实施规则

1. 修改前阅读仓库规范、相关文档、相邻实现和已有测试，并搜索可复用组件、工具和常量。
2. 保持 `domain / repository / service / modules / security / infrastructure` 等现有边界；初始化、迁移和修复脚本放入 `scripts/` 或 `migrations/`，不得由应用运行时自动执行。
3. 修改公开接口、配置、行为或部署方式时，同步更新对应文档和测试；文档与实现冲突时先调查，不凭空选择其一。
4. 外部输入必须校验类型、范围、长度、必填项和未知字段；认证授权默认拒绝，错误响应不得泄露栈、路径或内部实现。
5. 数据库使用参数化查询；敏感数据不得明文记录；密码、token、密钥、真实设备凭据和生产私钥不得硬编码或提交。
6. 前端使用现有 logger，后端使用 `tracing`，禁止遗留调试用 `console.log`、`println!` 或敏感日志。
7. 不修改与当前目标无关的文件，不覆盖其他协作者尚未提交的改动。

## 5. 提交后流水线验证

本项目禁止在本地执行测试、Lint、类型检查、构建验证或启动测试服务。测试机 `192.168.40.60` 是唯一验证环境；提交分支并创建/更新 MR 后，必须等待 GitLab MR 流水线完成阻断门：

- `verify:workspace-repair`：清理单 Runner 上的残留工作区；
- `verify:ci` + `verify:contracts:{ci,idcl,permissions,deployment}`：GitLab YAML、部署身份、脚本与安全合同静态检查；
- `verify:rdaemon`：`cargo fmt --check`、`cargo clippy --all-targets --locked -- -D warnings`、`cargo test --locked`；
- `verify:tenant-boundaries`：临时 PostgreSQL 集群上的租户边界与 IAM 行级安全测试；
- `verify:plugins`：Linux 上编译全部执行面，运行存储生命周期、SQL、RDP、录像与插件合同测试；
- `verify:frontend`：`pnpm run fmt:check`、`pnpm run lint`、`pnpm run typecheck`、`pnpm run test`、`pnpm run build`，随后检查发布包和 HTTPS 响应。格式和路由补丁保存在本作业产物中；
- `verify:browser`：下载同一流水线的 `Web/dist/` 与验收用后端程序，按专用版本清单复用浏览器归档，通过隔离的五个数据库、Redis、RDaemon、IdentityExecutor 和 Chromium 验证真实业务流程。浏览器作业失败同样阻止合入；
- `verify:toolchain-bootstrap`：按改动文件条件触发的工具链从零引导验证。

合入 `main` 后，涉及部署、配置、数据库或插件运行时的改动必须由授权客户端通过 GitLab Pipeline API 或 Web 受控入口触发“全量部署”流水线验证，且只能针对 protected 默认分支。全量部署是开发阶段破坏性全新初始化：先停止服务、重置 ADMS 应用数据库和 Redis namespace、清理旧部署产物，再从当前提交重新部署；不兼容旧数据、旧数据库结构、旧应用配置或旧版本回退。失败后保持停机，必须修复后重新执行全量部署。

插件必须在测试机 Linux 环境执行仓库 README 或 CI 定义的构建命令。Windows 只能阅读代码，不能据此宣称 Unix socket、SSH、guacd 或插件运行时链路通过。

所有提交至少执行：

```powershell
git diff --check
git status --short
```

流水线尚未执行或失败时，必须在 MR 中标注 `[CMD_ONLY]` / `[TEST_FAIL]`、事实、影响和建议动作；不得把本地命令、静态阅读或未执行的检查描述为通过。

## 6. Merge Request 要求

MR 应保持单一目标，并包含：

- 背景与问题；
- 解决方案和主要文件；
- 用户可见行为、API、配置、数据和安全影响；
- 实际执行的验证及结果；
- 未验证项、已知风险和回滚方法；
- 关联 Issue，以及不兼容变更的迁移步骤。

MR 流水线的 verify gate 是合并阻断条件。不要通过空报告、禁用校验、修改规则或伪造结果绕过失败；环境或 Runner 问题应按事实记录并由维护者处理。

项目使用现有共享 instance Runner执行带五个固定标签的验证作业。仓库和交付流程不得注册、编辑、暂停或重启 Runner，也不得为了调度验证作业把 MR 源分支临时提升为 protected ref。部署仍只允许 protected `main` 上由 Pipeline API触发的作业进入受控 root adapter。

合并前确认：

- 变更范围与目标一致，没有无关文件；
- 测试、文档、配置和实现保持同步；
- 提交历史清晰，提交信息符合本规范；
- 没有新增真实凭据、私钥、运行时数据或构建产物；
- 同一 MR HEAD SHA 上全部 `verify:*` 作业成功，包括 `verify:workspace-repair`、`verify:ci`、`verify:contracts:*`、`verify:rdaemon`、`verify:tenant-boundaries`、`verify:plugins`、`verify:frontend`、`verify:browser` 与按条件触发的 `verify:toolchain-bootstrap`。
