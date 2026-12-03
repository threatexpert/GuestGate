<h1 align="center">GuestGate</h1>

<p align="center"><strong>简体中文</strong> | <a href="./README_EN.md" lang="en">English</a></p>

<p align="center">
  <strong>VMware 虚拟机透明代理网关</strong><br>
  整机流量经指定代理转发 · 每台虚拟机可单独配置 · 严格隔离模式防止直连泄露
</p>

<p align="center">
  欢迎来 <a href="https://linux.do/t/topic/3274711">Linux.do</a>、<a href="https://www.v2ex.com/t/1261012">V2EX</a> 社区、微信群 <a href="./wechat-qr.svg"><img src="./wechat-qr.svg" width="57" height="57" align="absmiddle" alt="微信群二维码"></a> 讨论
</p>

---

GuestGate 为 VMware Workstation（Windows）和 VMware Fusion（macOS）虚拟机提供透明代理。选一台正在运行的虚拟机，填入上游代理地址，就能让虚拟机里的应用通过代理上网，无需逐个设置。

严格隔离模式默认开启。GuestGate 会把虚拟机接入专用网络，切断客户机到宿主机和其他虚拟机的直接网络连接。经网关转发的 TCP、UDP 和 DNS 请求使用所选上游代理，目的地址是否可达由上游的路由和访问规则决定。代理断开或 GuestGate 停止后，虚拟机仍留在这个网络，不会自动切回 NAT 或桥接上网。GuestGate 在启动时核实网卡绑定。运行中若自行改接 NAT、桥接或新增网卡，虚拟机可能通过新链路直连，GuestGate 不会定时检查或断开它。

## 选择下载包

按运行 GuestGate 的**宿主机**选择 ZIP。下表中的 `vX.Y.Z` 代表发布标签。`amd64` 表示 Intel 或 AMD 的 x64 架构，`arm64` 表示 ARM64。[下载最新发布包](https://github.com/threatexpert/GuestGate/releases/latest)

| 宿主机 | 发布包文件名格式 | 适用情况 |
| --- | --- | --- |
| Windows x64 | `GuestGate-vX.Y.Z-windows-amd64.zip` | VMware Workstation |
| Windows ARM64 | `GuestGate-vX.Y.Z-windows-arm64.zip` | 录制 DLL 已在 Windows 11 ARM 实测；Workstation 网关仍需兼容的宿主机驱动 |
| Intel Mac | `GuestGate-vX.Y.Z-macos-amd64.zip` | 已通过 Rosetta 测试并列出 Fusion 虚拟机；待 Intel Mac 实机验证 |
| Apple 芯片 Mac | `GuestGate-vX.Y.Z-macos-arm64.zip` | VMware Fusion，已用 Windows 11 ARM 客户机实测 |

Broadcom 列出的 Workstation 宿主机处理器为 Intel 或 AMD x86-64。[VMware Workstation 系统要求](https://knowledge.broadcom.com/external/article?legacyId=90112)

![GuestGate 主界面](./UI.png)

## 工作原理

**架构级防漏原理（零直出保障）**

1. **先切断外网：** 将虚拟机网卡设为仅主机模式（Host-Only）或隔离模式，从底层剥夺其直连公网的能力。
2. **通过网关转发** GuestGate 在宿主机上用 gVisor 的用户态 TCP/IP 协议栈处理虚拟机发出的数据包，再把外网流量转发给所选的上游代理。

**可靠性闭环：** GuestGate 是虚拟机通往外部的唯一桥梁。无论代理服务停止、程序意外退出还是上游节点故障，桥梁断开即刻彻底断网。

GuestGate 只把 TCP 和 UDP 交给外网转发路径。验证虚拟机的公网出口可以发起 DNS 查询或访问 HTTPS 站点；公网 ping 使用的 ICMP 不经过这个代理出口。

## 从宿主机访问虚拟机服务

在所选虚拟机的配置中点击「端口映射…」，添加规则并点击「应用」。会话运行中也可以在会话面板打开弹窗，修改或删除单条规则。应用后对应的监听端口立即更新，删除全部规则可关闭所有映射。以下规则允许宿主机访问这台虚拟机的远程桌面和文件共享：

```text
TCP 13389:3389
TCP 1445:445
```

会话取得虚拟机 IPv4 地址后，宿主机上的程序即可连接对应的回环端口，例如运行 `mstsc /v:127.0.0.1:13389`。GuestGate 经这台虚拟机的虚拟网卡访问目标服务，虚拟机看到的来源是虚拟网关 IP。请在虚拟机内启用对应服务，并允许来自网关 IP 的入站连接。

映射支持 TCP 和 UDP。省略监听地址时默认监听 `127.0.0.1`。要让其他设备访问远程桌面，可将第一行改为 `TCP 0.0.0.0:13389:3389`，然后连接宿主机的局域网 IP 和 13389 端口。也可以将 0.0.0.0 换成指定网卡的 IPv4 地址。外部访问受宿主机防火墙规则限制。停止会话会释放端口，切换上游或断开全部连接后，客户端需要重连。

## 隔离虚拟机文件管理

代理会话就绪后，在专用隔离网络的会话面板打开 **文件管理**。Windows 默认选择 PowerShell，Linux 默认选择 Python 3，也可以在弹窗中切换。弹窗显示所选语言的临时下载地址（`http://网关IP:端口`）和可编辑的单行示例。复制示例并粘贴到 Guest 中提示的终端，执行后会将脚本保存到当前目录并运行。脚本已包含当前会话的网关 IP、连接端口和一次性连接凭据。宿主机无需监听系统端口，Guest 无需启用入站文件共享。

也可以在 Guest 浏览器中打开下载地址，查看下载的脚本后手动运行。两种语言共用一次下载机会，任一脚本下载成功后，两个地址会同时失效。如果已用浏览器下载，请直接运行保存的文件。

脚本启动后会自动连接。Windows 默认共享 `C:\`，Linux 默认共享 `/`。要只共享指定目录，可在启动命令后加上 `-Folder 'D:\Share'`（PowerShell）或 `--folder '/home/user/share'`（Python）。连接成功后，可按目录浏览，拖入单个本机文件上传，或将选中的 Guest 文件另存到本机。传输期间可以浏览其他目录或取消传输；删除文件或空目录前会提示确认。两端都拒绝覆盖已有的同名文件。

点 **收起** 可隐藏窗口，连接和传输会继续。**文件管理** 按钮上的黄点表示等待 Guest 连接，绿点表示已连接。再点该按钮可回到原目录。点 **关闭** 或停止代理会话会结束连接。下次使用时，请复制并执行新会话的命令。未完成的传输需重新开始。

支持 Windows PowerShell 5.1、PowerShell 7，以及带标准库的 Python 3.7 及以上版本。客户端以运行它的 Guest 用户权限工作。[文件管理协议](./docs/file-protocol.md)

## 全局设置

在 **全局设置 → 常规 → 界面语言** 中可选择「随系统」「中文」或「English」，保存后立即切换。默认随系统，中文系统显示中文，其他系统显示英文。

点击主界面左侧的 **全局设置**，在右侧选择分类并修改参数，点击 **保存** 生效。在「网络」中可修改虚拟机 DNS 留空时使用的默认地址，在「出口 IP 对比」中可编辑两组查询站点、每批数量、补发间隔和单站超时，在「本机回连」中可选择宿主机局域网 IPv4 和探测时限。DNS 在下次启用会话时生效，探测设置在下次确认出口时生效。

设置保存在当前用户目录。Windows 使用 `%APPDATA%\GuestGate\settings.json`，macOS 使用 `~/Library/Application Support/GuestGate/settings.json`。

## macOS · VMware Fusion

解压 macOS 包，打开 **GuestGate.app**，选择只配置了一个网卡、使用 DHCP 的虚拟机，填写上游代理地址，点击 **启用隔离网络并代理**，按提示核对出口 IP。DNS 可留空，初始默认值为 `8.8.8.8`。创建专用网线时，macOS 会请求管理员授权。加密虚拟机可使用 Fusion 记在登录钥匙串中的密码。

严格隔离模式为每台虚拟机创建一对专用虚拟以太网接口（feth）。虚拟机无法直接访问宿主机端口或其他虚拟机。取消勾选严格隔离后，GuestGate 将网卡接入 Fusion 的「专用于我的 Mac」（VMnet1），同网段虚拟机可以互访，也可以访问宿主机对该网络开放的端口。共享模式要求 VMnet1 已启用 DHCP 和宿主机适配器，且宿主机未开启 IP 转发。启停时 GuestGate 按所选网卡的 MAC 设置或移除网关与 DNS，仅重启 VMnet1 的 DHCP 服务。同网段其他虚拟机恰好在此时续租，可能需要重试。

Mac 和 Windows 共用 Wails 界面。就绪后可查看上下行速度、累计流量、上游地址与服务、TCP、UDP 的探测结果。Mac 首次就绪会探测一次，此后可点「探测上游代理」。切换时可先核对新出口 IP。确认后旧连接全部断开，新连接使用新上游，流量累计保留。新上游的健康状态等待手动探测。「查看上游连接」支持筛选、断开单条或全部连接。Mac 版的配置按虚拟机保存在登录钥匙串中。TLS 解密与录制、逐条网络活动日志目前仅在 Windows 版提供。

## Windows 快速使用

在装有兼容的 VMware Workstation、虚拟网络驱动和 WebView2 的 Windows 宿主机上解压对应架构的 ZIP。`GuestGate.exe` 和 `GuestGateRecorder.dll` 需放在同一目录。虚拟机只配置一个网络适配器，并启用 DHCP 自动获取 IP。

1. 启动虚拟机，在宿主机打开 `GuestGate.exe`。首次启用代理时，Windows 会请求配置 VMware 网络和 DHCP 的权限。已有代理会话或已以管理员身份运行时，无需再次授权。
2. 在左侧选中虚拟机，填写上游代理地址，例如 `127.0.0.1:1080`。需要认证时可填 `socks5://用户名:密码@主机:端口`。
3. 点击 **启用隔离网络并代理**，核对出口 IP 和归属地。若 .cn 与非 .cn 站点看到不同出口，窗口会列出结果并告警。使用本机代理时，也会分别显示该代理能否连回宿主机回环地址和一个本机局域网 IPv4 上的临时端口，两项共用时限，默认 3 秒。核对后点击 **确认并启用代理**。虚拟机接入后，会话显示 **已就绪**，并自动探测一次上游代理服务、TCP 和 UDP。之后可点击 **探测上游代理** 重新检测。

| 上游协议 | 填写示例 | 转发能力 |
| --- | --- | --- |
| SOCKS5 | `127.0.0.1:1080` | TCP，UDP 取决于上游 |
| HTTP CONNECT | `http://127.0.0.1:8080` | TCP；DNS 也走 TCP，其他 UDP 无法转发 |
| GONC 加密 SOCKS5 | `socks5s://127.0.0.1:1080?psk=123456` | TLS 加密的 TCP；上游开启 UDP 时也支持加密 UDP |

GONC 的 `psk` 填上游使用的预共享密钥。HTTP 代理需要 Basic 认证时可填 `http://用户名:密码@主机:端口`。要使用 GuestGate 转发 DNS，HTTP 代理须允许 CONNECT 到所选 DNS 服务器的 53 端口。

每台虚拟机可单独勾选 **启用 FakeIP**，保存后在下次启动会话时生效，默认关闭。开启后，GuestGate 在客户机的普通 UDP/53、TCP/53 查询中为 A 记录立即返回合成 IPv4，AAAA 返回空应答。客户机访问合成地址时，TCP 和受上游支持的 UDP 使用原域名和端口交给代理。会话从 `198.18.0.0/16` 或 `198.19.0.0/16` 选一个与客户机子网和指定 DNS 错开的保留段。映射按虚拟机独立，切换上游或断开连接后继续有效，停止会话时释放。需要观察真实 DNS、NXDOMAIN 或访问保留段内实际服务时，请使用默认模式。其他记录类型和请求 DNSSEC 数据的查询继续使用指定解析器；应用自带的 DoH/DoT 作为普通代理流量转发。

**启用 IPv6** 默认关闭，在下次启动该虚拟机的代理会话时生效。严格隔离和仅主机模式均支持。启动时，GuestGate 在后台通过所选代理探测 IPv6 出口，IPv4 按原流程就绪。探测通过后，网关向这台虚拟机发送路由通告。启用了 IPv6 自动配置的虚拟机会获得 IPv6 地址和默认路由，可以经上游访问字面 IPv6 地址。UDP 仍取决于上游支持。IPv6 探测未通过时，可通过 **探测上游代理** 重试。

虚拟机到目的端口 53 的 UDP 流双向空闲 15 秒后回收。客机发来查询或网关发回回复都会重新计时。如果空闲时间已满，网关会取消这条流仍在等待的查询；同一 VM 其他流复用的上游 DNS 关联可以继续工作。其他目的端口的 UDP 流默认空闲 60 秒后回收。

DNS 查询默认通过上游代理使用 TCP。只有当前会话的 UDP 探测收到 DNS 回复后，才会改用 UDP。UDP 查询失败时，GuestGate 会通过同一代理用 TCP 重试。

对于启用了 VMware 部分加密的虚拟机（例如带虚拟 TPM 的 Windows 11），在 VMware 解锁时勾选“记住密码”。之后用同一 Windows 账户启用代理，GuestGate 会自动使用这台虚拟机的已保存凭据完成网卡检查和切换。

会话就绪后，在状态卡片点 **查看上游连接**，按类型、地址或端口筛选活动连接。列表显示目的地址、客户机源端点、宿主机本地端点和建立时间，也包含 SOCKS5 的 UDP 控制连接。可逐条断开，或点 **断开全部连接**。后者 会中断这台虚拟机当前的 TCP 和 UDP 会话，网卡和 DHCP 租约保留，应用可自行重连。点 **切换上游** 可选择是否核对新出口 IP；核对期间继续使用旧上游，取消或查询失败时继续原会话。确认后先断开旧连接，新连接统一走新上游。

点击 **停止代理** 可单独停止这台虚拟机的会话。要查看连接的目标地址、DNS 查询或失败原因，展开窗口底部的 **活动日志**。

## 录制沙箱通信

1. 在右侧 **解密与录制 → 证书与录制目录** 中点击 **导出宿主机 CA**，将 `GuestGate-host-ca.cer` 导入 Windows 客户机的“本地计算机 → 受信任的根证书颁发机构”。使用独立证书库的应用需在其证书库中导入。同一宿主机上的虚拟机共用这一张 CA；在模板内导入一次，克隆机即可继承。私钥使用 Windows 计算机级 DPAPI 保护，存于仅管理员和 SYSTEM 可访问的 `%ProgramData%\GuestGate-CA`。从旧版独立 CA 升级时，已配置信任的客户机或模板需导入这张共享证书一次。
2. 勾选 **启动代理时自动录制 TCP/UDP 流量并尝试解密 TLS**，启用代理，就绪后再运行样本。对于从 TLS 握手开始的 TCP 连接，GuestGate 沿已建立的代理隧道验证远端证书，与客户机单独协商 TLS，记录双向明文。Windows 检查站点证书的吊销状态时，GuestGate 在当前虚拟网关的 80 端口返回签名的 CRL；宿主机无需开放端口。若旧宿主机 CA 缺少 CRL 签名用途，点击 **导出宿主机 CA** 确认升级，并在客户机或模板中导入新证书。HTTP/1.1 和 HTTP/2 由 ProxyLane 还原；普通 TCP、DNS 和其他 UDP 也会进入录制。
3. 代理运行中也可以在会话卡片点 **开始录制流量并解密 TLS** 或 **停止录制**。每次开始都会创建新的录制目录，已有 TLS 连接可由应用重连或通过 **断开全部连接** 重新握手。停止录制后现有会话继续转发、停止写入，之后建立的 TLS 连接恢复透传。录制按钮旁的 **打开目录** 可直接打开本次录制的文件夹，悬停可查看完整路径。停止后显示 **最近录制 · 打开目录**。默认保存在 VMX 旁的 **虚拟机文件名 录制** 文件夹。点击 **更改位置** 可为这台虚拟机选择其他磁盘或目录，GuestGate 会在其中以 VMX 文件名和短标识区分同名虚拟机。新位置从下次录制生效，旧版哈希目录可通过 **打开旧版录制目录** 访问。每次会话有一个独立的 `recording-…` 文件夹，可在 ProxyLane 的“查看已有录制”中直接打开。交给分析工具时保留整个文件夹。先读 `manifest.json` 的完成状态和完整性信息，再按顺序读 `events-*.jsonl`，沿事件里的 `detail_file` 查看头部和正文。目录里的格式说明列出了其余字段，`guestgate.json` 标识来源虚拟机。

解密范围为直接运行在 TCP 上的 TLS。使用证书固定、客户端证书或私有信任库的连接可能握手失败，失败原因会进入活动日志。上游证书使用随包的 Mozilla 根证书离线校验。QUIC/HTTP/3 保留原始 UDP 数据报；STARTTLS 和应用层自行加密的载荷按原始流量记录。网关无法得知客户机进程 PID。每次录制上限 8 GiB，保留 512 MiB 磁盘空间；触及限制时，状态卡片会提示录制停止，旧录制会保留。

## 从源码构建

两个平台都使用 `go.mod` 指定的 Go 版本。双架构打包会在 `dist` 中分别生成带版本号的 `amd64` 和 `arm64` ZIP。

**Windows** 安装 Visual Studio C++ 构建工具（x64 和 ARM64）、Windows SDK 和 Rust 1.88.0 MSVC 工具链。将 LLVM 的工具目录加入 PATH，提供 `clang.exe` 及 `llvm-windres.exe` 或 `llvm-cvtres.exe`。仅构建 x64 时，也可沿用 GNU windres。将 ProxyLane 源码放在同级目录 `../ProxyLane`，本版验证的提交为 `de129bacbc10514c649c92ef335fc37bff36e02d`。

```powershell
rustup target add --toolchain 1.88.0 x86_64-pc-windows-msvc aarch64-pc-windows-msvc
.\scripts\build-windows.ps1 -Package
```

只构建一个包时使用 `-Package -Architecture amd64` 或 `-Package -Architecture arm64`。开发时运行 `.\scripts\build-windows.ps1`，在项目根目录生成宿主架构的 EXE 和录制 DLL。

**macOS** 安装含 Swift、Clang 和 macOS SDK 的 Xcode 命令行工具，在 Mac 上运行以下命令。默认构建 Intel 和 Apple 芯片两个应用包。构建脚本会校验主程序和所有辅助程序的架构及应用签名。

```sh
sh scripts/build-macos.sh                 # 两种架构
sh scripts/build-macos.sh dist arm64      # 仅 Apple 芯片；Intel 使用 amd64
```

默认使用本地签名，可通过 `CODESIGN_IDENTITY` 指定签名身份。

## GitHub 自动构建与发布

只有向 GitHub 推送新的 `v主版本.次版本.修订号` 标签才会构建并发布。打标签前，先同步界面、Windows 资源和 macOS 应用版本，并将对应提交推送到 `main`。

工作流构建 Windows 和 macOS 的 x64、ARM64 包。两个平台的测试通过且四个 ZIP 校验成功后，工作流将它们一起发布到 GitHub Releases。macOS 包使用本地签名。

## 许可证

[MIT License](LICENSE)
