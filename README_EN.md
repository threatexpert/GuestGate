<h1 align="center">GuestGate</h1>

<p align="center"><a href="./README.md" lang="zh-CN">简体中文</a> | <strong>English</strong></p>

<p align="center">
  <strong>Transparent proxy gateway for VMware virtual machines</strong><br>
  Route guest traffic through a proxy of your choice, configure each VM independently, and use strict isolation to prevent direct connections.
</p>

<p align="center">
  Join the discussion on <a href="https://linux.do/t/topic/3274711">Linux.do</a>, <a href="https://www.v2ex.com/t/1261012">V2EX</a>, or in our WeChat group <a href="./wechat-qr.svg"><img src="./wechat-qr.svg" width="57" height="57" align="absmiddle" alt="Scan to join the WeChat group"></a>.
</p>

---

GuestGate provides whole-VM and per-app proxying for VMware Workstation on Windows and VMware Fusion on macOS. Select a running VM and enter an upstream proxy address. Whole-VM mode requires no per-app configuration. Alternatively, configure only selected apps to use the gateway proxy.

Strict isolation is enabled by default. GuestGate connects the VM to a private network that prevents direct connections to the host and other VMs. The gateway sends TCP, UDP, and DNS traffic through the selected proxy by default. Each VM can block selected destinations or connect to them directly from the host.

If the proxy disconnects or GuestGate stops, the VM stays on the selected network. GuestGate checks the adapter binding at startup. If you manually switch to NAT or bridged networking, or add an adapter while the VM is running, the guest may gain a direct route. GuestGate does not periodically check for or disconnect those adapters.

## Choose a download

Choose the ZIP for the **host that runs GuestGate**. In the filenames below, `vX.Y.Z` represents the release tag. The `amd64` packages are for Intel or AMD x64 processors, and `arm64` packages are for ARM64 processors. [Download the latest release](https://github.com/threatexpert/GuestGate/releases/latest)

| Host | Package filename format | Compatibility |
| --- | --- | --- |
| Windows x64 | `GuestGate-vX.Y.Z-windows-amd64.zip` | VMware Workstation |
| Windows ARM64 | `GuestGate-vX.Y.Z-windows-arm64.zip` | The recording DLL has been tested on Windows 11 ARM. The Workstation gateway requires compatible host drivers. |
| Intel Mac | `GuestGate-vX.Y.Z-macos-amd64.zip` | Tested under Rosetta, including listing Fusion VMs. Testing on Intel Mac hardware is pending. |
| Apple silicon Mac | `GuestGate-vX.Y.Z-macos-arm64.zip` | Tested with VMware Fusion and a Windows 11 ARM guest. |

Broadcom lists Intel and AMD x86-64 processors for Workstation hosts. [VMware Workstation system requirements](https://knowledge.broadcom.com/external/article?legacyId=90112)

![GuestGate main window](./UI.png)

## How it works

1. **Isolate the adapter.** GuestGate connects the VM’s adapter to a host-only or private isolated network, removing its direct route to the internet.
2. **Forward through the gateway.** GuestGate uses gVisor’s userspace TCP/IP stack on the host to process packets from the VM. It applies the selected proxy mode and routing rules for that VM.

As long as the VM keeps this adapter configuration, GuestGate is its only route to the internet. When GuestGate stops, connections through the gateway stop. If only the upstream fails, allowed direct connections can still work.

GuestGate forwards TCP and UDP from the VM. Check the internet exit with an HTTPS request from an app configured for the selected mode. ICMP echo does not pass through the upstream proxy.

## Whole VM and per-app proxy modes

Each VM defaults to **Whole VM**, which requires no app setup. To proxy selected apps, stop the VM’s proxy session, choose **Per app**, set the guest proxy name and port, then start the session again.

1. In the app, select HTTP or SOCKS5. Both use host **guestgate.test** and port **3080** by default, without credentials. Both the name and port are editable. Ports 53 and 80 are reserved. This endpoint is served on the virtual gateway only.
2. HTTP supports ordinary requests and HTTPS CONNECT. Enable remote DNS (socks5h) for SOCKS5. UDP requires SOCKS5 UDP ASSOCIATE support in both the app and the upstream. HTTP upstreams cannot proxy UDP.
3. **FakeIP** and **Automatically proxy certificate validation traffic** are independent per-VM settings. The gateway always resolves the proxy name. With FakeIP on, ordinary A queries receive synthetic addresses and AAAA queries receive empty answers. With FakeIP off, direct domains use host DNS. Other standard UDP/TCP DNS queries on port 53 go through the upstream proxy to the configured resolver only when automatic certificate proxying is on. Otherwise they time out. Fully blocked domains receive no reply.
4. Block rules take priority, followed by direct rules. Names sent to the proxy or recovered from FakeIP can match domain and port rules. Apps using real IPs need a matching direct IP, CIDR or port rule to connect directly. Other connections outside the gateway proxy are blocked by default.
5. **Automatically proxy certificate validation traffic** is off by default. When enabled, the gateway accepts remaining TCP port 80 connections locally. It recognizes plaintext HTTP OCSP GET/POST requests and CRL or intermediate certificate downloads with a matching media type hint or CryptoAPI identifier. Only candidates go upstream. The server may receive a candidate request even if the response fails format checks and is withheld from the VM. There is no CA domain list, redirect following or HTTPS inspection in this feature. The guest still validates certificates.

These controls apply to traffic through GuestGate. Traffic to peers on a shared host-only network may bypass the gateway.

## Access guest services from the host

Click **Port mappings…** in the selected VM’s configuration and add a rule, then click **Apply**. During a running session, open the same dialog from the session panel to edit or remove rules. Applying updates the affected listeners immediately. Remove all rules to disable mappings. For example, to reach Remote Desktop and a file share on the same guest:

```text
TCP 13389:3389
TCP 1445:445
```

Once the session knows the guest IPv4 address, connect to the corresponding loopback port on the host. For example, run `mstsc /v:127.0.0.1:13389` on Windows. GuestGate connects through the selected VM’s virtual adapter. Enable the service in the guest and allow inbound connections from its virtual gateway IP.

Mappings support TCP and UDP. Omitting the listen address defaults to `127.0.0.1`. To make Remote Desktop available to other devices, change the first rule to `TCP 0.0.0.0:13389:3389` and connect to port 13389 on the host’s LAN IP. To bind a specific interface, use its IPv4 address in place of 0.0.0.0. The host firewall controls incoming access. Stopping a session releases its ports. Reconnect clients after switching upstreams or disconnecting all connections.

## File manager for isolated VMs

Open **File manager** in a ready, isolated VM session. Windows guests default to PowerShell and Linux guests to Python 3. You can switch languages in the dialog. The dialog shows a temporary download URL (`http://gateway-ip:port`) for the selected language and a one-line example you can edit before copying. Run the example in the indicated guest shell to save the script in the current directory and launch it. The script includes the current session’s gateway IP, connection port and one-time credential. This works without opening a host OS listener or enabling inbound file sharing on the guest.

You can also open the URL in the guest browser to download and inspect the script before running it. The two languages share one download per invitation. Once either download succeeds, both URLs expire. If you used the browser, run the saved file directly.

The script connects automatically and shares `C:\` on Windows or `/` on Linux by default. To share only a specific folder, append `-Folder 'D:\Share'` (PowerShell) or `--folder '/home/user/share'` (Python) to the launch command. Browse folders, drop a local file to upload, or choose a guest file to save to the host. You can browse during a transfer or cancel it. Deleting a file or an empty directory requires confirmation. Both ends preserve existing files if names collide.

Click **Hide** to keep the connection and any transfer active in the background. An amber dot on **File manager** means the window is waiting for the guest to connect. A green dot means the guest is connected. Click **File manager** again to return to the same folder. **Close** or stopping the proxy session disconnects the client. For the next session, copy and run its new command. Interrupted transfers start over.

The scripts support Windows PowerShell 5.1, PowerShell 7, or Python 3.7+ with its standard library and run with the guest user's permissions. [File management protocol](./docs/file-protocol.md)

## Traffic analysis

Open **Traffic analysis** in a VM’s active proxy session to see IP bytes observed by the gateway, including headers and retransmissions. The default view ranks domains and IPs by total bytes. **View flows** shows protocol and both endpoint addresses and ports. Sort by **First seen** to find newly active targets. Totals survive upstream changes and reset with the proxy session.

In per-app mode, the app’s requested destination takes precedence. A five-tuple shared by multiple destinations is listed under the gateway name or IP. Flow details always show the actual peer address and port on the guest link.

Otherwise, attribution uses observed A and AAAA answers and their CNAME chains, including FakeIP answers. A shared IP uses its first observed domain. Unidentified addresses appear as IPs. Hide trusted targets from the default view or select **Show hidden** to reveal them. The hidden list belongs to the VM and supports UTF-8 text import and export. **Block target** adds the selected domain or IP to the current VM’s block rules.

## Per-VM routing

Select a VM and open **VM configuration → Routing rules…**. Enter one destination with a required port per line under **Block** or **Direct from host**. Use domains, individual IPv4 or IPv6 addresses, or networks in CIDR notation. For example, `172.16.0.0/16:8000` matches port 8000 throughout that IPv4 network, and `[2001:db8::/32]:443` matches port 443 on that IPv6 network.

`*:8000` matches port 8000 on every forwarded destination, including domains, IPv4 and IPv6. Use a port number from 1 to 65535 or `:*` for all ports, as in `*.you.com:*`. Loading a previously saved VM profile adds `:*` to any rules that omitted a port. Pasted and imported rules require explicit ports. You can edit rules while this VM’s proxy session is ready. Click **Save** to apply them to new queries and connections immediately. Established connections keep their route.

**Export rules…** writes both lists to one UTF-8 text file. **Import rules…** validates the file and fills both lists for review. Click **Save** to keep the imported rules. **Copy routing rules** and **Paste rules** also transfer both lists. Legacy files with one `BLOCK` or `DIRECT` rule per line are also supported. You can also import and save rules during a session.

Blocks take priority. The DNS and FakeIP behavior below applies to **Whole VM** mode.

The host opens direct connections and sends unmatched traffic through the upstream proxy. With `*.you.com:*` in **Block**, the gateway answers DNS queries for `a.you.com` locally with NOERROR and zero answer records in either FakeIP mode. The wildcard covers subdomains. To include the base domain, add `you.com:*` on its own line.

With FakeIP off, a domain in the direct list selects the host system resolver for A and AAAA queries. A port on the domain entry has no effect on DNS. For example, if the host resolves `intranet.example.org` to `172.16.1.20`, also add `172.16.1.20:8000` or `172.16.0.0/16:8000` to send port 8000 directly. Other ports use the upstream unless another rule matches.

With FakeIP on, ordinary A queries receive a synthetic address. The gateway recovers the domain from its mapping and checks the connection port. A direct entry of `intranet.example.org:8000` is sufficient for port 8000.

With FakeIP off, a port-specific domain block alone still uses a synthetic A answer to identify the domain at connect time. Use IP rules for applications using encrypted DNS. Local traffic exchanged directly on a shared host-only subnet bypasses the gateway.

## Global settings

Open **Global settings** in the sidebar, choose a category, and click **Save** to apply your changes.

- **General → Interface language** offers **Follow system**, **中文**, and **English**. By default, Chinese-language systems use Chinese and all other systems use English. Saving a language change updates the interface immediately.
- **Network** sets the default DNS server for VMs whose DNS field is blank. The address takes effect the next time a proxy session starts.
- **Exit IP comparison** configures the two groups of lookup sites, the number of sites per batch, the delay before sending the next batch, and the timeout per site.
- **Host connectivity** selects the host LAN IPv4 address and the connection timeout for the local proxy check. Changes to probe settings take effect at the next exit confirmation.

Settings are stored per user in `%APPDATA%\GuestGate\settings.json` on Windows and `~/Library/Application Support/GuestGate/settings.json` on macOS.

## macOS with VMware Fusion

Extract the macOS ZIP and open **GuestGate.app**. Select a VM with one network adapter configured to obtain its address via DHCP. Enter the upstream proxy, click **Start isolated proxy**, and verify the exit IP when prompted. You can leave DNS blank to use the global default, initially `8.8.8.8`. macOS requests administrator authorization to create the private link. For encrypted VMs, GuestGate can use the password Fusion saved in the login keychain.

Strict isolation creates a dedicated pair of virtual Ethernet interfaces (feth) for each VM. This prevents the guest from connecting directly to host ports or other VMs. Clearing strict isolation connects the adapter to Fusion’s **Private to my Mac** network (VMnet1). VMs on that subnet can then reach each other and any host ports exposed to that network. Shared mode requires DHCP and the host adapter to be enabled on VMnet1, with IP forwarding disabled on the host.

When starting or stopping a shared session, GuestGate uses the selected adapter’s MAC address to set or remove its gateway and DNS configuration. It restarts only the VMnet1 DHCP service. Other VMs on the subnet may need to retry a lease renewal that coincides with the restart.

The Mac and Windows apps share the same Wails interface. Once a session is ready, the session card shows upload and download speeds, traffic totals, the upstream address, and service, TCP, and UDP probe results. On macOS, GuestGate probes the upstream when the session first becomes ready. Click **Test upstream proxy** to probe again.

When switching upstream proxies, you can verify the new exit IP before confirming. Confirmation closes existing connections. New flows follow the VM’s routing rules and proxied traffic uses the new upstream. Traffic totals carry over. Run a manual probe to check the new upstream. **View connections…** lets you filter connections and disconnect one or all of them. The Mac app stores per-VM configuration in the login keychain. TLS decryption, traffic recording, and per-event network activity logs are currently available on Windows only.

## Windows quick start

Extract the ZIP for your Windows host architecture. The host needs a compatible VMware Workstation installation, virtual network drivers, and WebView2. Keep `GuestGate.exe` and `GuestGateRecorder.dll` together. Configure the VM with one network adapter and enable DHCP in the guest.

1. Start the VM and open `GuestGate.exe` on the host. The first time you start a proxy, Windows requests permission to configure VMware networking and DHCP. An existing proxy session or an already elevated GuestGate process can reuse that authorization.
2. Select the VM in the sidebar and enter the upstream proxy address, for example `127.0.0.1:1080`. For SOCKS5 authentication, use `socks5://username:password@host:port`.
3. Click **Start isolated proxy** and check the exit IP and its reported location. If .cn and non-.cn sites see different exit IPs, GuestGate lists the results and shows a warning. For a local upstream proxy, it also checks whether the proxy can connect to temporary ports on the host’s loopback and LAN IPv4 addresses. Both checks share a deadline of three seconds by default. Click **Confirm and start proxy** to continue. Once the VM connects, the session shows **Ready** and GuestGate checks the upstream service, TCP, and UDP. Click **Test upstream proxy** to repeat the checks.

| Upstream protocol | Example | Forwarding support |
| --- | --- | --- |
| SOCKS5 | `127.0.0.1:1080` | TCP, plus UDP when supported by the upstream |
| HTTP CONNECT | `http://127.0.0.1:8080` | TCP, including DNS over TCP. Other UDP traffic cannot be forwarded. |
| GONC encrypted SOCKS5 | `socks5s://127.0.0.1:1080?psk=123456` | TLS-encrypted TCP, plus encrypted UDP when enabled upstream |

For GONC, set `psk` to the upstream’s pre-shared key. For HTTP Basic authentication, use `http://username:password@host:port`. To forward DNS through an HTTP proxy, the proxy must allow CONNECT to port 53 on the selected DNS server.

**FakeIP** is optional for each VM and defaults to off. Select **Enable FakeIP** to use it from the next session. Whole-domain blocks still return empty answers. For other ordinary guest DNS requests on UDP or TCP port 53, GuestGate immediately returns a synthetic IPv4 address for A queries and an empty answer for AAAA queries. When the guest connects to a synthetic address, GuestGate matches the original domain and port against the routing rules. Allowed connections use the upstream proxy by default.

Each session chooses either `198.18.0.0/16` or `198.19.0.0/16` to avoid the guest subnet and configured DNS address. Mappings are private to the VM, survive upstream switches and connection resets, and are released when the session ends. Leave FakeIP off to observe real DNS answers or NXDOMAIN responses, or to reach an actual service in the reserved range. Other record types and queries requesting DNSSEC data use the configured resolver. Application-managed DoH and DoT are forwarded as ordinary proxy traffic.

**Enable IPv6** defaults to off and takes effect at the VM’s next proxy session. It works in both strict isolation and host-only modes. At startup, GuestGate checks IPv6 egress through the selected proxy in the background while IPv4 starts as usual. After the check passes, the gateway sends that VM a router advertisement. Guests with IPv6 autoconfiguration gain an address and default route and can reach literal IPv6 destinations through the proxy. UDP availability depends on the upstream. Use **Test upstream proxy** to retry a failed IPv6 check.

A guest UDP flow to destination port 53 expires after 15 seconds of inactivity. Each query received from the guest or reply sent to the guest restarts the timer. Expiry cancels any outstanding query on that flow. Other flows can continue using the upstream DNS association shared by the VM. UDP flows to other ports use a 60-second idle timeout.

By default, GuestGate forwards DNS through the upstream over TCP. It switches to UDP only after the current session’s UDP probe receives a DNS response. If a UDP lookup fails, it retries over TCP through the same proxy.

For a partially encrypted VMware VM, such as a Windows 11 guest with a virtual TPM, select **Remember password** when unlocking it in VMware. Start the proxy under the same Windows account so GuestGate can use the saved credential to check and switch the adapter.

Once the session is ready, click **View connections…** to filter active connections by type, address, or port. The list includes each destination, the guest source endpoint, the local host endpoint, the connection time, and SOCKS5 UDP control connections. You can disconnect individual connections or select **Disconnect all…** to close the VM’s current TCP and UDP sessions. The adapter and DHCP lease stay in place so applications can reconnect.

Use **Switch upstream…** to change proxies. You can check the new exit IP while the old upstream continues serving traffic. Cancelling or a failed lookup leaves the current session active. Confirming closes the old connections and routes new ones through the new upstream.

Click **Stop proxy** to stop the selected VM’s session. Expand **Activity log** at the bottom of the window to inspect destinations, DNS queries, and errors.

## Record sandbox traffic

1. **Install the host CA.** Under **Decryption and recording → Certificate and recording folder**, click **Export host CA**. Import `GuestGate-host-ca.cer` into **Local Computer → Trusted Root Certification Authorities** in the Windows guest. Applications with their own trust stores need the certificate there as well. VMs on the same host share this CA, so clones can inherit trust from a template. Windows machine-level DPAPI protects the private key in `%ProgramData%\GuestGate-CA`, accessible only to administrators and SYSTEM. When upgrading from older per-VM CAs, import the shared certificate once into each guest or template that previously trusted an individual CA.
2. **Start a recording.** Select **Record TCP/UDP traffic and attempt TLS decryption when the proxy starts**, start the proxy, and wait for **Ready** before running the sample. For TCP connections captured from the TLS handshake, GuestGate verifies the remote certificate through the established proxy tunnel, negotiates a separate TLS connection with the guest, and records plaintext in both directions. When Windows checks certificate revocation, the virtual gateway serves a signed CRL on its own port 80. This requires no open port on the host. If an older host CA lacks CRL signing capability, click **Export host CA**, confirm the upgrade, and import the new certificate into the guest or template. ProxyLane reconstructs HTTP/1.1 and HTTP/2 traffic. Recordings also include plain TCP, DNS, and other UDP traffic.
3. **Control recording during a session.** Click **Record traffic and decrypt TLS** or **Stop recording** on the session card. Each recording gets a new folder. To capture the handshake for an existing TLS connection, reconnect the application or use **Disconnect all…**. Stopping a recording leaves existing connections running, stops writing traffic to disk, and restores TLS pass-through for new connections.

Click **Open folder** beside the recording control to open the current recording, or hover over the button to see the full path. After recording stops, **Last recording · Open folder** opens the most recent recording. By default, GuestGate creates a folder beside the VMX file using the VMX basename followed by the literal suffix ` 录制`. Use **Change location…** to choose a different drive or directory for this VM. In a custom location, GuestGate uses the VMX name and a short identifier to distinguish VMs with the same name. The new location takes effect with the next recording. **Open legacy recording folder** opens the older hash-based location.

Keep the entire `recording-…` folder together when sharing a session with an analysis tool. You can open it directly in ProxyLane’s existing-recording viewer. For programmatic analysis, first check completion and integrity in `manifest.json`, then read `events-*.jsonl` in order. Follow each event’s `detail_file` to the headers and body. The format guide in the recording folder describes the remaining fields. `guestgate.json` identifies the source VM.

GuestGate decrypts TLS carried directly over TCP. Certificate pinning, client certificates, and private trust stores can cause handshakes to fail. The activity log records the reason. GuestGate verifies upstream certificates offline using the bundled Mozilla roots. QUIC/HTTP/3 is recorded as raw UDP datagrams. STARTTLS and application-encrypted payloads are recorded as raw traffic. The gateway cannot identify the guest process ID. Each recording is limited to 8 GiB, and GuestGate reserves 512 MiB of free disk space. When either limit is reached, the session card reports that recording has stopped. Previous recordings are retained.

## Build from source

Both platforms use the Go version specified in `go.mod`. A dual-architecture build produces separate versioned `amd64` and `arm64` ZIPs in `dist`.

**Windows.** Install Visual Studio C++ Build Tools for x64 and ARM64, the Windows SDK, and the Rust 1.88.0 MSVC toolchain. Add the LLVM tools directory to PATH so it provides `clang.exe` and either `llvm-windres.exe` or `llvm-cvtres.exe`. GNU windres also works for x64-only builds. Place the ProxyLane source in the sibling directory `../ProxyLane`. The commit verified for this version is `de129bacbc10514c649c92ef335fc37bff36e02d`.

```powershell
rustup target add --toolchain 1.88.0 x86_64-pc-windows-msvc aarch64-pc-windows-msvc
.\scripts\build-windows.ps1 -Package
```

To build a single package, use `-Package -Architecture amd64` or `-Package -Architecture arm64`. For development, run `.\scripts\build-windows.ps1` to generate the host-architecture EXE and recording DLL in the project root.

**macOS.** Install the Xcode Command Line Tools, including Swift, Clang, and the macOS SDK. Run the following on a Mac. By default the script builds Intel and Apple silicon app bundles and verifies the architecture of the main executable and all helpers, as well as the app signature.

```sh
sh scripts/build-macos.sh                 # Both architectures
sh scripts/build-macos.sh dist arm64      # Apple silicon only. Use amd64 for Intel.
```

The script signs locally by default. Set `CODESIGN_IDENTITY` to use a specific signing identity.

## GitHub Actions builds and releases

To release a version, update the version in the UI, Windows resources, and macOS app, then push the corresponding commit to `main`. Create and push a new tag matching `vMAJOR.MINOR.PATCH` to trigger the build and release workflow.

The workflow builds Windows and macOS packages for x64 and ARM64. After both platforms pass their tests and all four ZIPs pass validation, it publishes the packages together on GitHub Releases. The macOS packages use local signing.

## License

[MIT License](LICENSE)
