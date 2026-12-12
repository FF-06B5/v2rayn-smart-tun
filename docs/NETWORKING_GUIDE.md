# SmartTun 三阶段网络原理学习手册（M1 → M2 → M3）

这份文档专门写给正在学计算机网络的你：不背枯燥概念，直接对照本项目的真实代码，一步步看懂 **一个软件怎么发包、为什么会暴露地区、以及我们如何在不开全局 TUN 的前提下精准接管它**。

---

## 第一阶段（M1）：先当“流量侦探”——怎么零成本判断软件要不要接管？

对应目录：`src/smarttun/v2rayn/` 与 `src/smarttun/analyzer/`

### 1.1 系统代理为什么管不住所有软件？
你在 v2rayN 里开启“系统代理”时，v2rayN 做的事情其实非常简单：
1. 在你电脑本地开一个监听端口（通常是 `127.0.0.1:10808`）；
2. 修改 Windows 注册表，告诉大家“请把请求发到 `127.0.0.1:10808`”。

**关键点**：这只是一个“君子协定”。
* 浏览器（Chrome/Edge）很听话，会主动去读注册表，把连接发给 `127.0.0.1:10808`；
* 但很多桌面客户端、游戏启动器、命令行工具、或者 Electron 应用里的 C++ 原生子进程，**根本不看注册表**，直接调用操作系统底层的 Socket `connect()` 直连外网 IP——于是就绕过了代理。

### 1.2 我们的零成本“证据模型”是怎么运作的？
在 `src/smarttun/analyzer/scorer.py` 里，我们不需要花钱调大模型 API，而是用 4 步确定性逻辑：
1. **自动同步代理基准**（`v2rayn/detector.py`）：只读解析 v2rayN 的 `guiNConfig.json`，拿到本地端口 `10808` 和它自带的离线 IP 归属地数据库 `Country.mmdb`。
2. **追踪父子进程树**（`analyzer/process_tracker.py`）：现代软件常常是主进程拉起一堆子进程发请求。我们沿着 `pid -> ppid` 向上追溯到应用根进程，把子进程的联网行为统一归并到主软件名下（同时遇到 `explorer.exe` / `powershell.exe` 这样的系统外壳就停下来）。
3. **离线 GeoIP 防误判**（`analyzer/geoip.py`）：
   * 先排除局域网/本机私网 IP（`127.0.0.0/8`、`192.168.0.0/16`、`10.0.0.0/8` 等）；
   * 再查 `Country.mmdb`：如果是中国大陆 IP（`CN`），说明这是微信/QQ/国内网站正常直连，**绝不误报**；
   * 只有**既没连 `127.0.0.1:10808`，目标又是非 `CN` 海外公网 IP**，才计入绕过代理的强证据！
4. **规则打分与双源采集**（`analyzer/collector.py` + `scorer.py`）：
   * 普通权限下用 `psutil` 定时轮询系统连接表（简单但可能漏掉几十毫秒的短连接）；
   * 管理员权限下用 WinDivert `WINDIVERT_LAYER_SOCKET` 内核事件监听，每一次 `connect()` 瞬间捕获，一条短连接都不漏！

---

## 第二阶段（M2）：真正的硬核底层——不用全局 TUN，怎么只接管一个进程？

对应目录：`src/smarttun/interceptor/`

### 2.1 先搞懂包长什么样（IPv4 + TCP / UDP）
一个发往互联网的数据包，像套娃一样包着几层信封（见 `interceptor/packet.py`）：

```text
+-----------------------+-----------------------+------------------------+
|  IPv4 首部 (20 字节)   |  TCP (20B) / UDP (8B) |  应用层数据 (HTTP/TLS)  |
| 源IP (12..16)         | 源端口 (0..2)          | 例如 TLS ClientHello   |
| 目的IP (16..20)       | 目的端口 (2..4)        | 或 DNS 查询报文        |
| 协议号 (6=TCP,17=UDP) | 校验和 (改包必重算!)   |                        |
+-----------------------+-----------------------+------------------------+
```

**重要原则**：只要改了包里的任何 IP 或端口，**必须重新计算 IP 校验和与 TCP/UDP 校验和**（`recalc_ipv4_checksums` / `WinDivertHelperCalcChecksums`），否则操作系统协议栈会认为数据损坏直接丢弃！

### 2.2 为什么传统 TUN 会把所有软件卷进去，而 WinDivert 不会？
* **传统 TUN**：在 Windows 里装了一张虚拟网卡，并改写路由表 `0.0.0.0/0` 指向它。路由表只认目标 IP、不认进程 PID，所以全电脑流量都得先进虚拟网卡绕一圈。
* **WinDivert（基于 Windows WFP 过滤框架）**：我们在驱动层只订阅 **出站 IPv4 TCP/UDP**（`ip and not loopback and outbound and (tcp or udp)`）：
  * 所有从外网下载回来的正常入站包压根不进 Python；
  * 收到出站包时，根据 `(协议, 源端口)` 瞬间反查 `ProcessTracker` 拿到 PID；
  * 如果这个进程不在我们的接管名单里（比如微信、国内网游），**立刻原样放行**！

### 2.3 精妙绝伦的 `streamdump` 反射 NAT 技巧（`packet.py` + `engine.py`）
如果直接把目标进程的包丢给 v2rayN `10808` 是不行的——因为目标进程发的是“原始 TCP 包”，而 v2rayN 的 `10808` 端口说的是 **SOCKS5 协议**（需要先握手告诉它“帮我连哪个域名和端口”）。

怎么把原始 TCP 流无损接进我们自己写的 Python `AsyncTcpRelay`（监听本机 `17891` 端口）呢？
我们在 `rewrite_tcp_reflection_to_local` 里用了经典的 **IP/Port 反射技巧**：

1. **去程（App → 本地中继）**：
   * App 原本发了一个**出站包**：`Src = 本机IP:54321  →  Dst = 海外IP:443`；
   * 我们记下账本 `NatTable[54321] = (海外IP, 443)`；
   * 把包改写成：`Src = 海外IP:54321  →  Dst = 本机IP:17891`，并把方向翻转为 **`Outbound = 0`（入站包）** 注入回去！
   * Windows 协议栈收到这个入站包，以为是远程机器 `海外IP:54321` 来连接我们监听的 `17891` 端口，于是系统自带的内核 TCP 协议栈自动帮我们完成了三次握手！
2. **中继（本地中继 → v2rayN）**：
   * `AsyncTcpRelay` 接受连接后，看对方端口号 `54321`，一查 `NatTable[54321]` 就知道 App 原本想去 `海外IP:443`；
   * 再顺手查 `DnsDomainCache` 或偷看 TLS 首包的 **SNI 扩展（`extract_tls_sni`）**，拿到真实域名（如 `api.openai.com`）；
   * 用 **SOCKS5 协议（`socks5.py`）** 告诉 v2rayN `127.0.0.1:10808`：“帮我连 `api.openai.com:443`”，然后全双工搬运字节！
3. **回程（本地中继 → App）**：
   * `AsyncTcpRelay` 发回的数据包，在出站时是 `Src = 本机IP:17891 → Dst = 海外IP:54321`；
   * WinDivert 抓住 `SrcPort == 17891` 的出站包，查 `NatTable[54321]`，把它改写回 `Src = 海外IP:443 → Dst = 本机IP:54321`，同样翻转为 **`Outbound = 0`（入站）** 注入！
   * App 收到回包，完全察觉不到中间被透明代理过，连一行代码都不用改！

### 2.4 为什么还要拦截 DNS（UDP 53）和 QUIC（UDP 443）？
* **防 DNS 泄漏（`AsyncDnsProxy`）**：目标进程问本地路由器 DNS 时，容易拿到被污染或国内调度的错误 IP。我们把目标进程的出站 UDP 53 截下来，走 **SOCKS5 TCP 隧道连 `1.1.1.1:53`**（RFC 1035：前面加 2 字节长度头），拿到真实海外 IP 后：
  1. 把 `IP -> 域名` 记进 `DnsDomainCache`（1 毫秒后 TCP 连这个 IP 时就能把真实域名传给 v2rayN！）；
  2. 伪装成原 DNS 服务器的源 IP 构造一个入站 UDP 回包注入给 App。
* **QUIC 降级（UDP 443）**：很多现代客户端默认走基于 UDP 443 的 HTTP/3 (QUIC)，既不利于 TLS SNI 识别，又容易被运营商限速。默认把目标进程的 UDP 443 丢弃，客户端会在几十毫秒内自动平滑降级到 TCP 443（和 Xray 自身规则原理一致）；如果某个游戏确实需要纯 UDP，则可以单独打开它的 `enable_udp_proxy` 走 **SOCKS5 UDP Associate**。

---

## 第三阶段（M3）：把硬核引擎封装成“人人能双击上手”的开源成品

对应目录：`src/smarttun/runtime.py`、`web/`、`tray.py`、`cli.py`

1. **单一事实来源（`runtime.py`）**：CLI、托盘、Web 面板都只和 `SmartTunRuntime` 对话，避免状态不同步。
2. **实时事件总线（FastAPI + WebSocket）**：分析器一旦发现新绕过软件，或拦截器转发了新连接，通过监听回调同步推给浏览器面板和系统托盘通知，无需前端疯狂轮询。
3. **优雅降级（Graceful Degradation）**：考虑普通用户第一次双击可能没开管理员权限或没下驱动，程序不会直接红字崩溃，而是自动切入“只读观测模式”并在顶部给出清晰指引和一键 UAC 提权按钮——这是把“个人脚本”变成“成熟开源工具”最关键的一步。

---

## 推荐的源码阅读顺序（按难易度）

1. `src/smarttun/models.py` → 先看懂全局数据结构与证据模型；
2. `src/smarttun/v2rayn/detector.py` + `analyzer/geoip.py` + `analyzer/scorer.py` → 看懂 M1 零成本诊断；
3. `src/smarttun/interceptor/packet.py` + `socks5.py` → 配合 `tests/test_packet_and_nat.py` 单步跑一遍，亲眼看二进制报文怎么拆解和改写；
4. `src/smarttun/interceptor/relays.py` + `engine.py` → 把 DNS/TCP/NAT/WinDivert 串成完整闭环；
5. `src/smarttun/runtime.py` + `web/server.py` + `tray.py` → 看懂如何做成完整的桌面伴侣产品。
