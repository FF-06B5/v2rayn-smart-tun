# v2rayn-smart-tun (SmartTun)

[![CI](https://github.com/FF-06B5/v2rayn-smart-tun/actions/workflows/ci.yml/badge.svg)](https://github.com/FF-06B5/v2rayn-smart-tun/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/FF-06B5/v2rayn-smart-tun?label=Download%20EXE&color=2563EB)](https://github.com/FF-06B5/v2rayn-smart-tun/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](pyproject.toml)

**简体中文** | [English](README_EN.md)

> **v2rayN 零全局 TUN 伴侣插件**：零成本离线自动诊断哪些软件绕过了系统代理，并基于 **WinDivert 2.2** 仅对目标软件（及其子进程树）进行单进程透明接管，其余国内软件 100% 不经过任何虚拟网卡。

---

## 为什么做这个工具？

平时在 Windows 上使用 v2rayN 时，经常遇到一个两难选择：
* **只开系统代理（不开 TUN）**：国内软件直连丝滑，但很多桌面客户端（Electron 子进程、游戏启动器、C++/Go/Rust 客户端、CLI 工具）不遵循系统代理或走 UDP/QUIC，导致直接连出去暴露地区、进不去软件。
* **打开全局 TUN 模式**：所有软件都被卷进 `0.0.0.0/0` 虚拟网卡，虽然能解决不听话的软件，但哪怕国内直连也要在本地多绕一遍“内核态 ↔ 用户态”拷贝，还容易和校园网、WSL、Docker、局域网或游戏反作弊产生冲突。

**SmartTun** 的思路很克制：**不改系统路由表，不建全局虚拟网卡。**
1. **自动侦探（零 AI API 费用）**：复用 v2rayN 自带的离线 `Country.mmdb` 与本地规则打分，后台静默观测哪些软件绕过了 `127.0.0.1:10808` 直连海外 IP、走 QUIC(UDP 443) 或泄漏 DNS，以“证据链卡片”提醒你一键接管，同时绝不误伤正常直连的国内软件。
2. **真·单进程精准接管**：用 WinDivert 驱动仅捕获目标软件（含其所有子进程）的出站包，通过 IP/Port 反射 NAT 将 TCP 透明转发给 v2rayN 本地 SOCKS5 端口（自动附带 DNS 缓存或 TLS SNI 嗅探到的真实域名），同时拦截其 UDP 53 经代理远程解析防 DNS 泄漏、默认丢弃 UDP 443 促使其平滑降级 TCP。
3. **三档单软件策略自由切换**：
   * `smart_proxy`（**智能接管**）：局域网永远直连，公网带真实域名送进 v2rayN 复用你的国内外分流规则（可选仅拦海外 IP）；
   * `force_proxy`（**强制全走代理**）：局域网直连，全部公网 TCP 与 DNS 强制经代理，专治严苛地区风控；
   * `direct_bypass`（**直连加速 / 忽略**）：彻底不进转发器，零性能开销且不再弹窗提醒。

---

## 方案对比

| 维度 | 仅开系统代理 | 全局 TUN 模式 | **SmartTun + v2rayN 系统代理** |
| :--- | :---: | :---: | :---: |
| 国内软件是否经过虚拟网卡 | 否 | 是（需本机绕一遍再直连） | **否（零虚拟网卡）** |
| 不读系统代理的海外软件 | ❌ 绕过直连 / 进不去 | ✅ 可接管 | **✅ 自动发现 + 单进程接管** |
| 与 WSL / Docker / 校园网冲突风险 | 极低 | 较高 | **极低（不改全局路由表）** |
| 单个软件自由设“全代理 / 直连加速” | 不支持 | 需手动写复杂规则 | **✅ Web 面板一键三档切换** |

---

## 系统架构

```mermaid
flowchart LR
    Other["国内/常规软件"] -.->|"零拦截 / 原生直连或系统代理"| Net["物理网卡 / v2rayN 10808"]
    Target["目标软件 (含子进程树)"] -->|"出站 TCP / UDP53 / UDP443"| WD["WinDivert 2.2 过滤线程"]
    WD -->|"SOCKET 事件 + Country.mmdb"| Ana["零成本诊断评分引擎"]
    WD -->|"TCP 反射 NAT"| Tcp["AsyncTcpRelay (TLS SNI/DNS 域名)"]
    WD -->|"UDP 53 拦截"| Dns["AsyncDnsProxy (SOCKS5 TCP 查 1.1.1.1)"]
    Tcp -->|"SOCKS5 CONNECT"| V2["v2rayN 127.0.0.1:10808"]
    Dns -->|"SOCKS5 TCP DNS"| V2
    Ana <--> UI["系统托盘 + FastAPI Web 控制面板 (127.0.0.1:17890)"]
```

---

## 快速上手（Windows 10 / 11 x64）

### 方式一：直接下载 EXE 双击运行（推荐普通用户，零环境配置）

无需安装 Python、Git 或敲任何 PowerShell 命令：

1. 前往 **[GitHub Releases 最新版本页面](https://github.com/FF-06B5/v2rayn-smart-tun/releases/latest)** 下载单文件 **`SmartTun.exe`**（附 `SmartTun.exe.sha256` 可校验完整性）。
2. 在 **v2rayN** 中关闭内置 TUN 模式，保持 **「自动配置系统代理」** 开启。
3. **直接双击 `SmartTun.exe`** 打开原生桌面软件（无黑框，自带中/英文切换）：
   * 首次运行在顶部横幅点击 **「一键下载驱动」**（自动从官方源下载并强制校验 WinDivert 2.2.2 SHA-256，网络受限时自动回退经 v2rayN 本地代理拉取）；
   * 点击 **「以管理员重启」** 通过 UAC 提权后，顶部横幅亮绿 **● 单进程接管已生效** 即可开始按软件接管！
4. **（强烈推荐）开启无感伴生**：在软件内切到 **「伴生与设置」** 打开顶部伴生开关，以后只需像平时一样直接打开原版 `v2rayN.exe`，1~2 秒内 SmartTun 自动唤醒，关闭 `v2rayN.exe` 后自动休眠。

> **为什么没有把 WinDivert 驱动打包进仓库？**
> 出于开源安全与透明原则，本仓库不提交二进制 `.sys`/`.dll`，首次点击界面按钮即从 WinDivert 官方源下载并强校验 SHA-256 后自动缓存到 `%APPDATA%\v2rayn-smart-tun\runtime\windivert\`，之后无需重复下载。

---

### 方式二：从源码运行（开发者 / CLI 高级用户）

需要 **Python 3.11+**（推荐使用 [uv](https://docs.astral.sh/uv/)）：

```powershell
git clone https://github.com/FF-06B5/v2rayn-smart-tun.git
cd v2rayn-smart-tun
uv sync

# 1. 检测本机 v2rayN 端口、TUN 开关与离线 Country.mmdb（普通权限即可）
uv run smarttun detect-v2rayn

# 2. 下载并校验官方签名 WinDivert 2.2.2 驱动
uv run smarttun setup-driver

# 3. 管理员 PowerShell 中启动（会自动脱离黑框独立运行，关掉终端软件继续工作）
uv run smarttun start
```

### 核心交互体验亮点
* **原生 Win11 Fluent 浅色毛玻璃桌面窗**（基于 Edge WebView2，自带专属蓝绿渐变任务栏图标，支持四边/四角自由拉伸尺寸，右上角支持 **中 / EN** 实时切换，点 `×` 自动收进系统托盘，绝不双开）；
* **真实软件图标选择器**：自动过滤系统杂项进程，展示运行中软件的真实 `.exe` 图标，也支持 `📂` 浏览选择未启动的程序；
* **明确成功接管标识**：后台每 2 秒零流量探活 `127.0.0.1:10808` SOCKS5 握手——先开 SmartTun 后开 v2rayN 也能自动放行防断网，v2rayN 一上线 2 秒内顶部横幅切绿 **● 单进程接管已生效**，每个被接管软件左侧同步亮起柔和呼吸绿点。

---

## 常见问题（FAQ）

* **Q：为什么要管理员权限？**
  A：加载官方签名的 WinDivert 2.2 内核驱动（`WinDivert64.sys`）需要 Windows 管理员权限（与 v2rayN 开 TUN 权限要求相同）。普通权限运行会自动优雅降级为“只读诊断体检模式”。
* **Q：SmartTun 会修改我的 v2rayN 配置或系统路由表吗？**
  A：**完全不会。** SmartTun 对 v2rayN 仅做只读解析（读 `guiNConfig.json` 与 `Country.mmdb`），也绝不创建虚拟网卡或修改 `0.0.0.0/0` 默认路由表。
* **Q：不装 v2rayN、用 Clash / sing-box / 其他本地 SOCKS5 代理能用吗？**
  A：完全可以！在「伴生与设置」里把本地 SOCKS5 端口改成你的代理端口（例如 `7890` / `7897`）即可。

---

## 常用 CLI 命令

```powershell
# 对指定软件跑 12 秒网络体检并打印证据链（普通权限即可）
uv run smarttun doctor discord.exe --duration 12

# 终端实时观测绕过代理的可疑软件
uv run smarttun watch

# 命令行管理单软件三档策略
uv run smarttun rule list
uv run smarttun rule set discord.exe force_proxy
uv run smarttun rule set wechat.exe direct_bypass
uv run smarttun rule remove discord.exe

# 仅前台运行 Web 面板，不启动系统托盘
uv run smarttun start --no-tray
```

---

## 开发测试与打包

```powershell
# 安装开发依赖并运行全套单元测试与集成测试
uv sync --extra dev
uv run pytest -v

# 打包为单文件 Windows 可执行程序（dist/SmartTun.exe + .sha256）
.\scripts\build_exe.ps1

# 或打包为便携目录版（dist/SmartTun/SmartTun.exe）
.\scripts\build_exe.ps1 -Mode onedir
```

---

## 原理教程

如果你对底层网络原理感兴趣，欢迎阅读配套的 **三阶段原理拆解手册**：[docs/NETWORKING_GUIDE.md](docs/NETWORKING_GUIDE.md)，结合本项目真实代码从零讲透 **DNS、TCP、UDP、离线 GeoIP、WinDivert 驱动、IP/Port 反射 NAT、TLS SNI 嗅探与 SOCKS5 协议**。

---

## 合规与安全模型

* **本地纵深防御**：控制面板仅监听 `127.0.0.1`，内置严格 `Host` 白名单（防 DNS Rebinding）、`Origin` 校验与每次启动随机生成的 256-bit 会话令牌 `X-SmartTun-Token`（防跨站 CSRF 与 WebSocket 劫持），前端零内联事件并启用严格 `CSP (script-src 'self')` 防 DOM XSS。
* **驱动完整性校验**：`WinDivert.dll` 与 `WinDivert64.sys` 不内置在源码仓库中，下载与每次管理员加载前均强制核验官方 WinDivert 2.2.2 SHA-256 哈希，防止本地 DLL 劫持篡改。
* **零凭据读取与防环路**：对 v2rayN 仅只读解析 `guiNConfig.json` 的端口与开关，并以只读 SQLite 白名单（`mode=ro`）提取节点显示名、延迟与订阅流量备注，绝不读取节点地址、端口、UUID、密码或订阅 URL；内置不可覆盖的排除名单严禁拦截系统核心与代理核心进程。
* **适用环境提示**：无感伴生计划任务（`/RL HIGHEST`）适合单用户个人 Windows 电脑使用；请勿在多用户共享且源码目录对其他非信任用户可写的环境中开启高权限伴生任务。
* 本工具仅用于本地网络流量诊断、开发调试与合规的进程级分流优化，不上传任何流量或进程隐私数据。

## License

[MIT License](LICENSE)
