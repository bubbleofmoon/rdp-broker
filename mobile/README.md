# RDP Broker · iPhone 与 Android 测试版

[Mac 原生预览和终端版](mac/README.md)共用此仓库。Mac 原生应用和 iPhone 共用链接预览、规则管理、连接状态和数据包处理。Mac 版使用独立的安装包、系统扩展和用户钥匙串。

两个 App 都在本机建立 VPN，离开家庭 Wi-Fi 后可直接连接服务器。仅接受本项目带证书指纹的私密链接。手机端需要 v0.7.0 或更新的服务器，建议使用 [v0.7.1](https://github.com/bubbleofmoon/rdp-broker/releases/tag/v0.7.1)。旧版服务器只支持 TCP，手机端将拒绝建立不完整的连接。

[使用方法](#使用方法) · [构建](#构建) · [分流与订阅](#分流与订阅) · [测试](#测试)

## 使用方法

1. 打开 RDP Broker，选择扫描二维码或粘贴链接。可以把自己的链接编码成二维码，请在可信设备离线生成。不要上传给二维码网站，也不要把链接、二维码、配置或密钥放进工单。
2. 核对服务器地址和端口，确认保存。Android 用系统密钥库里的密钥加密凭据，iPhone 用本机钥匙串。更换或移除连接前请先断开。
3. 点主按钮，允许系统创建 VPN。首次默认手动连接。安卓的 VPN 服务有前台通知，允许通知后可从中断开。
4. 需要自动重连时打开「自动唤醒」。手动断开会暂停恢复，直到你再次主动连接。设备管理员强制的常开策略优先。切换网络可能打断已打开的连接。
5. 在 Android 可以从快捷设置添加开关。iOS 可以从「快捷指令」选择连接、断开、切换或查询状态。在支持的 iPhone 上可以把切换快捷指令分配给操作按钮。iOS 18 还提供控制中心开关。请先在 App 内完成 VPN 授权，锁屏操作可能要求认证。

## 构建

此分支在 [Mobile VPN 工作流](https://github.com/bubbleofmoon/rdp-broker/actions/workflows/mobile.yml?query=branch%3Acodex%2Fmobile-vpn) 产出测试文件。查看对应提交的结果，确认构建、模拟器及网络检查分别通过。GitHub 的临时工作流附件需要登录，过期后可以重建。

### Android

支持 Android 10 及以上的 arm64-v8a 和 x86_64。`android-debug` 附件中是手机 APK。请从自己信任的构建取得。测试签名会随全新的构建机变化。如果提示签名不匹配，需先确认原有配置已有备份，再决定是否移除旧的测试安装。卸载会清除本机数据。面向自己设备的长期使用请在本地管理固定签名，别把私钥放到仓库或公共 CI。

开发机需要 Go 1.27.5、JDK 17 或 21、Android SDK 36、构建工具 35 或以上和 Android NDK。设置 `ANDROID_HOME`，从仓库根目录运行以下命令。

```sh
sh mobile/scripts/bind.sh android
sh mobile/scripts/android.sh
```

输出为 `mobile/build/rdp-broker-android-debug.apk`。设备系统、VPN 权限和常开模式会影响启动行为。[Android VPN 开发指南](https://developer.android.com/develop/connectivity/vpn)

### iPhone

主应用和 Packet Tunnel 需要 iOS 17 或以上。控制中心扩展需要 iOS 18。`ios-simulator` 附件中的 `Broker.app` 面向 Mac 上的模拟器。先解压，在 Mac 上启动一个模拟器，再运行以下命令。

```sh
xcrun simctl install booted Broker.app
xcrun simctl launch booted io.github.bubbleofmoon.rdpbroker
```

在安装有 Go 和 Xcode 的 Mac 上，从仓库根目录运行下面的命令。生成的 Xcode 项目、框架与构建目录不会纳入版本管理。

```sh
sh mobile/scripts/bind.sh ios
bash mobile/scripts/ios.sh project
open mobile/ios/Broker.xcodeproj
```

**真机签名**  在 `mobile/ios/project.yml` 中设置自己团队能注册的 `BROKER_BASE`，重新生成项目，为三个目标选择同一开发团队。注册主应用、`.tunnel` 和 `.controls` 三个标识符以及 `group.<BROKER_BASE>`。核对它们的 Network Extensions 与 App Groups 权限。主应用与 Packet Tunnel 还须共享 `$(AppIdentifierPrefix)<BROKER_BASE>.shared` 钥匙串访问组。不要把开发证书或描述文件提交到本仓库。

在 Xcode 中选择真机并运行 Broker。首次打开后需主动导入、确认和允许系统 VPN 权限。模拟器截图只能确认界面可运行。真机授权、蜂窝切换、锁屏控制、按需唤醒和耗电量请用真实签名与设备核实。[Apple 网络扩展配置](https://developer.apple.com/documentation/xcode/configuring-network-extensions) · [Apple 部署要求](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)

## 分流与订阅

- **全局**  请求系统交付 IPv4、IPv6 默认路由。由服务端转发 TCP 和 UDP。服务端默认拒绝内网、回环、保留地址，部分 LAN 资源可能无法访问。系统自有流量或更具体的本地路由仍由平台管理。
- **规则**  「管理规则」接受 HTTPS 订阅或粘贴文本。先看预览，确认后应用，连接中修改在下次连接时生效。DIRECT 交给设备默认网络，PROXY 或 VPN 进入 VPN。未匹配时默认 VPN，也可以在末尾指定 FINAL。没有被系统选中的流量仍可能直接联网。
- **DNS**  向系统指定 `1.1.1.1` 作为 VPN 解析器并覆盖它的路由。如输入明确将该解析器直连，会拒绝应用。自带解析器的应用和系统保留流量可能不同。连接服务器所需的域名解析及首次检查规则在 VPN 接管之前进行。
- **断线**  已进入客户端的数据只提交到认证服务端。手动断开或 VPN 被系统移除后，系统可以恢复普通网络。该应用不承诺断网保护。需要强制策略时在系统设置里检查常开 VPN 和阻止非 VPN 连接。
- **刷新**  默认每 24 小时检查，订阅可选 1–168 小时，可手动更新，也会在建立连接时检查是否过期。要修改现有订阅的刷新时间，进入「管理规则」调整小时数，选择「仅调整现有订阅间隔」。无需重新输入网址。系统可以延迟计划执行。更新前验证完整列表，失败保留上一版。订阅 URL 需要指向公共 HTTPS 端点并直接返回列表，不跟随重定向，单次最多 4 MiB。

以下示例让两条私网段交由本地网络处理，其他地址交给 VPN。实际内网范围由你的网络决定。

```text
IP-CIDR,192.168.0.0/16,DIRECT
IP-CIDR6,fd00::/8,DIRECT
FINAL,PROXY
```

按标准网段书写，例如 `192.168.0.0/16`。同级条件按文本顺序首次命中，明确的例外优先。两个平台使用同一份互不重叠的系统路由，最多 512 条。空列表、冲突、未知动作、无法表示的条件或超限不会部分生效。

**域名与 GFWList 只用于预览**  支持 `DOMAIN` 精确域名、`DOMAIN-SUFFIX` 标签边界后缀、IDNA、部分 AutoProxy 域名和 `@@` 例外。带路径、正则或通配符的条目可能无法映射到网段。多个站点可以共享同一个 IP，不能凭 IP 可靠地还原域名。预览会列出无法支持的条目数量和首批行号。此类列表不会替换已启用的网段。[Apple 的路由说明](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic) · [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers)

## 测试

在 Linux 上从仓库根目录运行以下命令。数据包测试创建一个临时网络命名空间，内含一对虚拟网络栈和一次性认证服务端。不会更改个人手机或家庭网络。

```sh
cd mobile
go mod verify
go test -race -count=1 ./...
sh scripts/packet-lab.sh
sh scripts/measure.sh
go test -bench BenchmarkIndex -benchmem -run '^$' ./policy
```

按平台验收时先测试拒绝授权、主动停止和重复点击。然后在自己控制的服务器上对照服务端看到的 TCP 与 UDP 请求来源，检查 IPv4、IPv6、DNS 和局域网去向。切换网络、冷启动与锁屏时分别测试手动、自动和已暂停状态。把损坏的规则和过期的下载作为反例。记录系统和版本，请勿附带链接或密钥。

### 速度与资源占用

在 Linux x86_64、Go 1.27.5、Intel Core i5-14600K 上使用固定长度的小写域名，运行 `scripts/measure.sh`。下表记录一次样本。每种规模单独启动进程，峰值 RSS 包含测试程序、正在使用的索引及重建中的副本。重载期间继续查旧索引，直到新索引完整可用。未计入 DNS、网络、界面或手机系统调用。

| 域名规则数 | 构建并首次查询 | 热查询 | 未命中 | 重建 | 重建时查询 P99 | 进程峰值 RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 0.153 ms | 62 ns | 56 ns | 0.255 ms | 82 ns | 2.73 MiB |
| 5,000 | 1.29 ms | 66 ns | 58 ns | 4.16 ms | 126 ns | 6.48 MiB |
| 50,000 | 23.0 ms | 82 ns | 62 ns | 21.9 ms | 133 ns | 29.1 MiB |

命中与未命中的 Go 基准在这组常见域名上均为零次堆分配。域名按标签从右向左查找，耗时受域名长度和规范化影响。IPv4 与 IPv6 分别最多检查 32 和 128 位。数据不能当作手机上的性能保证或所有类型都为常数时间的证明。

使用 [GFWList 固定样本](https://github.com/gfwlist/gfwlist/blob/a6a05373d52d1438605c48f715a0aa76a8701f22/gfwlist.txt) 做兼容检查，读出 4,187 个可预览的域名条件与 286 个不支持的条件，输入共包含 32 个例外标记。未将这份列表激活。需要复测时可把本机保存的公开样本路径作为 `sh scripts/measure.sh` 的唯一参数，脚本只报告数量。
