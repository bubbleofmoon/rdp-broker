# Mac 安装和卸载

前往 [Mac 测试构建](https://github.com/bubbleofmoon/rdp-broker/actions?query=workflow%3A%22Mac+client%22+branch%3Acodex%2Fmac-client)，选择最近一次通过的构建，在页面下方下载附件。下载 GitHub Actions 附件需要登录 GitHub。两个版本独立安装，配置也各自保存。

| 要做什么 | 下载哪个附件 | 如何安装 | 如何卸载 |
| --- | --- | --- | --- |
| 在终端使用客户端 | `rdp-broker-terminal-mac.zip` | 解压后双击 `Install.command` | 输入 `rdp-broker uninstall` 并确认 |
| 在 Mac 窗口和菜单栏预览原生应用 | `RDP-Broker-Preview.pkg` | 双击安装包，安装到个人的 `~/Applications` | 打开应用的「设置 → 卸载应用」并确认 |

两份附件均为开发构建。原生版需要 macOS 14 或更新版本。**原生预览版没有 Developer ID 签名、公证或 VPN 授权**，可试用界面、二维码识别和规则管理。只有获得 Apple 授权的正式构建才能保存连接、开启登录项和使用系统 VPN。请保留 macOS 的安全保护。如果系统拦截预览包，请使用自己的本机开发构建或等待经过公证的安装包。

## 终端版

打开新的「终端」窗口，输入 `rdp-broker`。首次安装不会注册后台服务。导入链接后，可按 **b** 选择登录启动。确认后将链接保存在个人目录，下一次登录时生效。若想立即启动，先退出正在使用该端口的前台界面，再运行 `rdp-broker client -autostart=start`。重开 `rdp-broker` 即可查看已运行的客户端。

- **ATTACH** 表示正在查看后台服务，按 **q** 只关闭面板。**FOREGROUND** 表示当前终端承载连接，退出面板会停止连接。
- 再按 **b** 取消下次登录启动。可用 `rdp-broker client -autostart=status` 查询注册状态。
- 在面板按 **u** 检查稳定版，确认后才会更新。后台进程在下一次启动时加载新程序。
- 在设置中选择卸载，或运行 `rdp-broker uninstall`。确认后会移除本次安装的登录项、命令、受管理的 PATH 行、保存的链接、密钥和诊断历史。请先保存仍需保留的资料。其他用户的文件、单独指定的外部文件和原生应用不会被清理。

默认命令位于 `~/.local/bin/rdp-broker`。若这个目录不符合权限要求，则使用 `~/.rdp-broker/bin/rdp-broker`。安装器只为默认的个人安装目录添加 PATH 行，遇到软链接或不可写的 shell 配置会保留原文件。

若此前手动删除了程序，并且确定不再需要本机连接，可在解压后的终端版文件夹运行 `bash install.sh --uninstall --purge` 清理剩余文件。这条命令直接删除已知的个人设置和密钥，不再提示确认。若仍有登录项、运行记录或其他安装，请先通过原安装处理。

### 已发布的安装器提示 Cellar 不安全

v0.7.1 及之前的安装脚本可能在检查 Homebrew 的 `gh` 时报告 `unsafe group/world-writable directory without sticky bit`。不要递归修改 Homebrew 权限。使用上面的终端测试附件即可避开这个旧依赖。终端预览包依靠你信任的构建来源，包内校验和用于发现文件损坏。

以下一行命令会下载**最新正式版**。等正式版包含此改动后，它才能在没有 `gh` 的 Mac 上完成网络安装。当前测试分支不会替换已发布的脚本。

```bash
curl -fsSL https://github.com/bubbleofmoon/rdp-broker/releases/latest/download/install.sh | bash
```

它信任下载的安装脚本。新安装器使用 macOS 自带工具检查首个程序的 SHA-256，再由程序验证对应版本的 GitHub 签名材料。详情见[安装校验说明](../../REFERENCE.md#verified-installation)。

## 原生应用

- **⌘L** 粘贴私密链接，或选择「读取二维码」打开本地 PNG 或 JPEG。预览只显示主机和端口。取消后不写入钥匙串。请勿把链接或二维码交给第三方网站。
- 在签名版中，确认保存后按 **⌘Enter** 或使用菜单栏连接。首次连接需要批准系统扩展和 VPN 配置。系统若要求重启，请先重启再继续。服务端需要 v0.7.0 或更高版本。
- 「全局」和「按网段」沿用 iPhone 的[规则语法及限制](../README.md#分流与订阅)。DNS 通过 VPN 发给 1.1.1.1。域名和 GFWList 可以预览，无法表示为系统路由的规则不会替换现有配置。应用驻留菜单栏时按计划检查订阅，睡眠后和连接时补查。刷新失败保留上一版，更改在下次连接时应用。
- 默认手动连接。开启「自动恢复」只影响下一次手动建立的连接。网络恢复或唤醒后可重连。手动断开后保持暂停。**⌘,** 打开设置。「登录时打开」只启动应用。关闭窗口不等于退出或断开。
- 选择「检查更新」后查看可用的原生版本，确认下载后核对文件大小、SHA-256、Developer ID 安装器签名和 macOS 安装策略，再由系统安装器接管。缺少原生安装包时不会下载终端版替代。
- 「移除」只删除当前连接和本应用的 VPN 配置。「卸载应用」还会停用系统扩展、移除登录项，将应用移到废纸篓后清除本地资料。若系统要求重启或拒绝移动应用，保留凭据和规则，完成系统操作后可重试。macOS 自己维护的安装回执不包含连接资料。
- 正式版安装在系统的 `/Applications`。若 Mac 要求管理员才能移除应用，可选择保留资料，或再次确认「清除资料并在访达中显示」。后者会删除本机资料并退出，随后在访达中将已选中的应用移到废纸篓。

## 从源码构建

在配有 Xcode 的 Mac 上使用 `mobile/go.mod` 指定的 Go 版本，从仓库根目录运行以下命令。

```bash
sh mobile/scripts/bind.sh mac
bash mobile/scripts/mac.sh
bash mobile/scripts/mac.sh check-distribution
```

预览安装包位于 `mobile/build/mac/RDP-Broker-Preview.pkg`。`check-distribution` 只验证正式标识和包结构。输出的 `layout-only.pkg` 不供安装或发布。重新构建 Go 代码时先重跑第一条命令。终端测试包可在没有已装任务的干净 Mac 上运行 `bash scripts/test_mac_terminal.sh` 构建，输出为 `bin/mac/rdp-broker-terminal-mac.zip`。

有关正式签名、授权、更新文件和实机测试，请阅读[分发检查表](DISTRIBUTION.md)。
