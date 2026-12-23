
### FreeRDP 版本维护

BaseConnection 使用随源码封存的 FreeRDP 3.33.1，在验证任务中校验官方发行归档的 SHA-256 并检查实际链接的 ABI。升级到下一版时，应同时更新归档、版本与哈希，并对 NLA、TLS、传统 RDP 128 位、证书校验和 FileExchanger 运行回归，再切换部署版本；在线构建不追踪浮动 `latest`。

运行 `python3 Plugins/baseConnection/check-freerdp-release.py` 检查官方最新稳定版。退出码 2 表示需要更新归档并重新执行兼容测试；网络错误不代表版本已是最新。

RDP 会话显式开启 `force-lossless`，保证 guacd 到浏览器的图像更新使用无损编码；Windows 到 guacd 请求 32 位色、使用传统位图与绘图指令，不声明有损图形管线、色彩降级或色度抽样能力。服务端策略仍可限制实际色深；高动态画面可能消耗更多带宽。共享盘和动态分辨率使用各自的通道。CI 的临时服务核对证书变更拒绝、TLS 1.2/1.3 下的首条 CredSSP 消息及传统 RDP 客户端声明的 128 位加密能力。完整域登录和桌面显示仍需在相应 Windows 版本上验收。

Debian 12 Runner 缺少 Kerberos 开发文件时，构建脚本从随仓库校验的 Debian `krb5-multidev` 和 `comerr-dev` 提取头文件，链接宿主维护的 MIT Kerberos 运行库。不会全局安装开发包，也不会关闭 NLA/Kerberos。

3.33.1 构建时应用 WinPR 的缓冲区长度修正，避免缩小非自有流时按旧容量复制。升级时须复核上游实现并更新或移除此版本补丁。
