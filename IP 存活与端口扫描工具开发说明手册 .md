# IP 存活与端口扫描工具开发说明手册 (C/S 原生桌面版)

## 1. 项目概述
本工具是一款**纯 C/S 架构**的跨平台内网资产发现与端口探测桌面应用。完全采用 Go 语言开发，包括核心扫描引擎和原生桌面图形界面，不依赖任何 Web 浏览器组件或本地 Web 服务。工具面向网络安全工程师，提供高准确率的 IP 存活发现、深度主机信息采集、高速端口扫描和服务指纹识别，所有功能均在客户端本地完成，无需与远程服务端通信（除指纹库在线更新外）。

### 1.1 核心设计原则
- **纯原生**：零 Web 依赖，GUI 由 Go 原生渲染（Fyne 基于 OpenGL/Metal/DirectX）。
- **高性能**：Goroutine 并发池 + 令牌桶速率控制 + 零拷贝数据管道。
- **跨平台**：Windows 10+ / macOS 11+ / Linux (X11/Wayland) 均提供原生体验。
- **安全合规**：强制免责声明、输入严格校验、非授权使用防护。
- **可扩展**：插件化信息采集、自定义指纹规则、可编程 CLI 模式。

### 1.2 适用场景
- 企业内部资产盘点与暴露面梳理
- 渗透测试前期信息收集
- 安全合规检查（等保、ISO 27001）
- 物联网/OT 网络设备发现
- 网络变更监控与基线对比

---

## 2. 功能需求

### 2.1 IP 存活探测模块（功能一）
**目标**：快速、准确地发现指定网段或 IP 列表中的存活主机，并尽可能提取主机详细信息。支持 Windows、Linux 和 macOS 操作系统。

#### 2.1.1 目标输入
- 支持多种 IP 格式（**含 IPv6**）：
  - 单一 IPv4：`192.168.1.1`
  - 单一 IPv6：`2001:db8::1`, `fe80::1%eth0`（支持 Zone ID）
  - CIDR 网段 IPv4：`192.168.1.0/24`
  - CIDR 网段 IPv6：`2001:db8::/64`
  - 范围段 IPv4：`192.168.1.1-192.168.1.254`
  - 逗号分隔混合格式：`192.168.1.1,10.0.0.0/24,2001:db8::/64,172.16.1.1-172.16.1.50`
- 支持从 TXT/CSV 文件导入目标（一行一个 IP/网段/范围）。
- **目标排除列表**（黑名单）：支持输入排除 IP/网段，扫描时跳过命中条目。
- **一键导入本机网段**：自动检测本机所有活跃网卡的 IP 与子网掩码，生成扫描目标。
- **最近目标历史**：下拉列表记住最近 20 次输入的目标。

#### 2.1.2 探测方式
- **ICMP Ping**：
  - IPv4: ICMP Echo Request (Type 8)
  - IPv6: ICMPv6 Echo Request (Type 128)
  - 可解析 TTL 初始值推断操作系统类别
- **TCP Ping**：向常用端口（默认 80, 443, 445, 22, 3389, 8080, 135，可自定义）发起 SYN 或 Connect 探测。
- **UDP Ping**：向特定 UDP 端口（如 53, 161, 123, 137）发包，通过 ICMP Unreachable 或响应判断。
- **ARP Ping**：仅限本地子网，极速发现（IPv4 专用）。
- **NDP (Neighbor Discovery) Ping**：IPv6 本地链路邻居发现（替代 ARP）。
- **SCTP Ping**：向 SCTP 端口（如 3868 Diameter, 2905 M3UA）发送 INIT 块探测（电信/5G 网络场景）。
- **混合模式**：多种方式交叉验证，输出置信度评分，大幅降低误报/漏报。
  - 置信度算法：至少两种探测方式确认 → 高置信度；单一方式确认 → 中置信度；仅间接证据 → 低置信度。
  - 用户可自定义置信度阈值筛选展示。

#### 2.1.3 探测参数配置
- 并发主机数（同时探测的 IP 数量），带滑块调节。
- 每种探测的超时时间（毫秒级）与最大重试次数。
- 自定义 TCP/UDP 探测端口列表（可编辑文本框）。
- **TTL 分析开关**：是否对响应 TTL 进行操作系统推测。
- **发包间隔控制**：最小发包间隔（防 IDS/IPS 告警），可设为 0 即全速。
- **源 IP/网络接口选择**：
  - 多网卡环境下指定出口网卡（按名称或 IP 选择）。
  - 支持自定义源 IP 地址（用于绕过 ACL 或指定 VLAN）。

#### 2.1.4 主机信息提取
存活主机自动触发以下背景采集（不阻塞扫描）：
- **MAC 地址及厂商**：ARP/NDP 表 + 内置 IEEE OUI 数据库（可在线更新）。
- **主机名**：
  - NetBIOS/NBNS 节点状态请求（NBTStat），获取计算机名、工作组/域名、MAC。
  - LLMNR (Link-Local Multicast Name Resolution) 查询。
- **mDNS/DNS-SD 名称**：查询 `.local` 名、设备类型、服务类型（_http._tcp, _ssh._tcp 等）。
- **Reverse DNS (PTR 记录)**：反向 DNS 解析获取 FQDN。
- **操作系统识别**（被动）：
  - IPv4 TTL 初始值 + 窗口大小 + IP ID 序列特征 + TCP 选项顺序。
  - IPv6 Hop Limit + 流标签特征。
  - SMB/CIFS 协商报文（NTLMSSP 中的 OS 版本信息）。
  - HTTP Server 头 + 页面特征。
  - SSH Banner (SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4)。
  - FTP/SMTP/IMAP/POP3 Banner。
- **设备型号/类型**：
  - UPnP SSDP 发现（`M-SEARCH`），获取设备描述 XML URL、设备类型、型号。
  - SNMPv1/v2c 系统信息（`sysDescr`, `sysName`, `sysObjectID` — 需 community string，默认 `public`）。
  - HTTP 页面标题 + favicon hash 推断（Shodan 风格指纹）。
- **结果字段（完整）**：IP、MAC、MAC 厂商、主机名(FQDN)、NetBIOS 名、工作组/域、mDNS 名、操作系统及版本、设备类型/型号、探测方式、平均延迟(ms)、TTL/HopLimit、置信度(0-100)、首次发现时间、最后更新时间。
- **信息采集超时**：每个信息采集插件有独立超时（默认 3s），超时即丢弃该插件结果，不影响其他插件。

#### 2.1.5 交互与输出
- 存活主机实时列表，支持**多列排序**、**关键字筛选**、**置信度区间筛选**。
- **自定义列显示**：右键点击表头可选择显示/隐藏列。
- 勾选主机一键导入"端口扫描"目标。
- **主机详情面板**：双击某行弹出详情窗口，展示该主机所有采集字段、原始 Banner。
- **标记/标签系统**：对主机添加颜色标签或自定义文本标签（如"核心路由"、"DMZ"、"待确认"），标签持久化存储。
- 导出结果至 CSV/JSON/Excel/HTML 表格。
- **复制功能**：右键单行可复制 IP、MAC、主机名、整行等多种格式。

---

### 2.2 端口扫描模块（功能二）
**目标**：针对指定 IP 进行高速端口扫描，完成服务与指纹识别，Web 服务支持右键浏览器打开。支持 Windows、Linux 和 macOS 操作系统。

#### 2.2.1 目标输入
- 单一 IPv4/IPv6。
- IP 地址段（支持 2.1.1 所有格式，含 IPv6）。
- TXT/CSV 文件导入。
- **直接导入功能一探测到的存活 IP**（勾选列表条目，支持全选/反选）。
- **从端口扫描历史结果中二次选取目标**。

#### 2.2.2 端口配置
- 预定义组：
  - Top 100 / Top 1000 / Top 5000（基于 Nmap 端口频率统计）
  - 常见服务端口 (Top 20)
  - Web 端口组 (80, 443, 8080, 8443, 8000, 8888, 9090, 3000, 5000, 4000)
  - 数据库端口组 (1433, 1521, 3306, 5432, 6379, 27017, 9200)
  - 远程管理端口组 (22, 3389, 5900-5905, 23, 5631)
  - 邮件服务端口组 (25, 110, 143, 465, 587, 993, 995)
  - Windows 服务端口组 (135, 139, 445, 3389, 5985, 5986)
  - 工业控制/OT 端口组 (502, 102, 20000, 44818, 47808)
  - 全端口 (1–65535)，含 IPv6 全端口
- 自定义范围：`80,443,8000-8080,9000`（支持混合）。
- 从文件导入自定义端口列表。
- **智能端口推荐**：根据主机存活探测中已发现的开放端口（如 TCP Ping 命中的），自动推荐优先扫描的端口列表。

#### 2.2.3 扫描方式
- **TCP Connect**：全连接，稳定可靠，无需特殊权限，适用于所有平台。
- **TCP SYN**：半开扫描，高速但需 root/管理员权限（界面给出权限提示）。
- **TCP ACK**：探测防火墙规则，判断端口是否被过滤。
- **TCP NULL/FIN/Xmas**：隐蔽扫描，探测防火墙/IDS 行为及操作系统 TCP 栈指纹。
- **TCP Window**：基于窗口大小的开放端口判断（某些系统）。
- **TCP Maimon**：FIN/ACK 探测（BSD 派生系统）。
- **UDP 扫描**：发送特征负载（DNS、SNMP、NTP、DHCP 探针），检测响应或 ICMP Unreachable。
- **IPv6 特殊扫描**：IPv6 下禁用 ARP，使用 ICMPv6 和 NDP 辅助发现。
- **SCTP INIT 扫描**：适用于电信/5G 信令网络端口发现。

#### 2.2.4 速率与优化
- 可调节并发连接数（1–5000）和全局发包速率（1–100000 pps），带实时速率曲线显示。
- **自适应退避**：
  - 检测到丢包率 > 5% 时自动降速至当前速率的 70%。
  - 丢包率恢复正常（< 1%）后逐步回升（每次 +10%）。
  - 用户可关闭自适应，固定速率扫描。
- **扫描窗口动态调整**：根据目标数量、端口数量、网络延迟自动计算最优并发窗口。
- **连接复用**：对单个 IP 的多个端口尽量复用连接（减少三次握手开销，适用 Connect 模式）。
- **扫描预热**：先发送少量探测包评估网络质量，再动态调整参数。
- **分段扫描**：大网段 (>1000 IP) 自动分片为多个子任务，避免内存压力。

#### 2.2.5 服务与指纹识别
- 端口开放后，基于指纹库发送探针并匹配响应。
- **指纹库**：
  - 默认内置 **Nmap Service Probes**（`nmap-service-probes`），解析其规则进行服务/版本识别。
    - 完整支持：`Probe`, `match`, `softmatch`, `ports`, `sslports`, `totalwaitms`, `tcpwrappedms`, `rarity`, `fallback` 指令。
    - TLS/SSL 探针自动触发 ALPN 协商，提取证书链。
  - 可选加载 **Rapid7 Recog** 指纹（XML）增强 HTTP、FTP、SSH 等组件的识别。
  - **自定义指纹库**：用户可通过指定 JSON/YAML 格式的自定义探针规则文件，扩展私有协议或特定设备的识别。
  - **指纹调试模式**：对指定 IP:Port 可查看匹配过程中尝试了哪些探针、哪些规则命中/未命中。
  - **在线更新**：一键从官方 GitHub 仓库下载最新指纹文件并校验 SHA256 后合并，支持代理设置。更新前自动备份当前库。
- **提取信息（完整）**：
  - 服务名称（如 `http`, `ssh`, `mysql`）
  - 应用名 + 版本（如 `Apache httpd 2.4.57`）
  - 额外信息（如 `(Ubuntu)`）
  - 主机名（SSL 证书 CN/SAN）
  - 操作系统类型推断（如 `Linux`, `Windows`）
  - 设备类型（如 `router`, `printer`）
  - SSL/TLS 详情：证书链、有效期、颁发者、主题、SAN、密钥算法、密钥长度、TLS 版本支持、密码套件列表
  - HTTP 详情：状态码、标题、Server 头、技术栈指纹(Wappalyzer 风格)、favicon hash、robots.txt 存在性、sitemap.xml 存在性
  - SSH 详情：协议版本、服务端软件及版本、支持算法列表（Host Key, KEX, Cipher, MAC）
  - 数据库详情（MySQL/MSSQL/PostgreSQL/MongoDB/Redis）：版本号、认证方式、是否需要密码
- **结果展示字段（完整）**：IP、端口、协议(TCP/UDP/SCTP)、状态(Open/Closed/Filtered/Open|Filtered)、服务名、应用名、版本号、详细信息摘要、扫描方式、响应延迟、指纹置信度、TLS 状态。

#### 2.2.6 Web 服务交互
- 识别到 HTTP/HTTPS 服务时，结果条目提供**右键上下文菜单**。
- 菜单项：
  - **浏览器打开** → 调用系统默认浏览器打开 `http://IP:Port` 或 `https://IP:Port`。
  - **浏览器打开（指定协议）** → 若识别为 HTTPS 但证书无效，允许用户选择 http/https 打开。
  - **复制 URL** / **复制 IP:Port** / **复制完整 Banner**。
  - **查看 HTTP 响应预览** → 内嵌 HTTP 客户端，显示响应头、响应正文（截取前 10KB）、渲染 HTML 纯文本摘要。
  - **查看 SSL 证书详情** → 弹出证书查看器，显示证书链、有效期、SAN 列表。
  - **导出截图** → 调用无头浏览器（可选功能，需额外配置）对页面截图保存。

#### 2.2.7 结果处理与导出
- 实时表格展示，动态更新，支持按端口状态、服务类型、协议等筛选。
- **增量导出**：扫描过程中可随时导出当前已有结果。
- 导出格式：CSV、JSON（结构化）、Excel (.xlsx)、HTML 报告（带搜索/排序的交互式表格）。
- **扫描会话管理**：
  - 自动保存扫描会话（含配置、结果、时间戳）。
  - 历史会话列表：按时间、目标、发现数排序。
  - 可加载历史会话到结果视图（只读模式），或基于该会话配置发起**二次扫描**。
  - 会话数据存放于本地应用数据目录，支持自定义保存路径。
  - **会话对比/差异分析**：选择两个相同目标的历史会话，对比端口变化（新增/关闭/服务变更）。

---

### 2.3 高级探测与枚举模块（功能三）
**目标**：针对已发现的存活主机，提供更深层次的信息枚举与漏洞感知能力。

#### 2.3.1 服务枚举与利用前探测
- **SMB/CIFS 枚举**：
  - 列出共享（`NetShareEnum`），识别可匿名访问的共享。
  - SMB 协议版本与方言探测（SMBv1/v2/v3）。
  - 操作系统版本与补丁级别（通过 SMB 协商）。
  - 域/工作组信息提取。
- **SNMP 枚举**：
  - 常见 Community String 测试（public, private, internal, manager, readonly 等 ~20 个）。
  - 成功认证后获取 `sysDescr`, `sysName`, `sysObjectID`, `sysContact`, `sysLocation`。
  - 接口信息（`ifDescr`, `ifType`, `ifSpeed`, `ifPhysAddress`, `ifInOctets`, `ifOutOctets`）。
  - 路由表简要信息。
- **数据库服务探测**：
  - MySQL/MariaDB：版本、认证插件、TLS 支持。
  - PostgreSQL：版本、认证方式。
  - MSSQL：版本、实例名、NTLM 挑战（用于 Hash 捕获）。
  - Redis：版本、是否需要密码、`INFO` 输出（若未认证）。
  - MongoDB：版本、认证机制。
  - Elasticsearch：版本、集群名、节点信息。
- **Docker/K8s 服务检测**：
  - Docker Remote API 检测（`:2375`, `:2376`）
  - Kubernetes API Server 探测（`:6443`, `:443`），提取版本信息
  - etcd 服务探测（`:2379`）

#### 2.3.2 网络路径追踪
- **多协议 Traceroute**：
  - UDP Traceroute（类 Unix 传统方式）
  - ICMP Traceroute（Windows tracert 方式）
  - TCP Traceroute（指定端口，穿透防火墙）
- 结果可视化：在存活主机列表中可选显示到目标主机的跳数（Hop Count）。
- 对关键节点（路由器）自动标注。

#### 2.3.3 漏洞感知（可选模块，用户可关闭）
- **CVE 关联提示**：
  - 根据识别出的服务名称 + 版本号，查询内置的 CPE→CVE 映射表（离线精简库，约 50MB）。
  - 在结果中以图标标识风险等级：🔴严重 / 🟠高危 / 🟡中危 / 🔵低危。
  - 不执行任何漏洞验证或利用，仅作信息提示。
  - CVE 库支持在线增量更新。
- **弱口令提示**：对 FTP(21)、SSH(22)、Telnet(23)、MySQL(3306)、Redis(6379)、MSSQL(1433) 等服务标注"建议检查认证强度"。
- **过期/自签名证书提示**：SSL 证书过期、自签名、弱密钥（< 2048 位 RSA）标黄警告。

---

### 2.4 补充功能（必须）

#### 2.4.1 GUI 界面
- **纯原生 GUI 界面**：
  - 基于 **Go 原生 GUI 库**（如 Fyne、Gio 或 Walk），不包含任何 Web 技术（HTML/CSS/JS）。
  - 界面风格现代，支持暗色/亮色主题切换，布局清晰：左侧配置面板，右侧多标签结果区，底部状态栏和日志窗口。
  - 所有操作均在本地窗口完成，无浏览器依赖。
- **主窗口布局**：
  - 左侧窄面板（可折叠）：目标输入、导入按钮、探测方式勾选、速率滑块、高级设置、开始按钮。
  - 右侧主区域：多标签页容器（"存活主机" | "端口扫描" | "扫描统计" | "会话管理"）。
  - 底部状态栏：进度条 + 实时统计 + 停止按钮 + 耗时。
  - 可拖拽分隔条调整各面板大小。
- **交互细节**：
  - 支持 **Ctrl+F** 在结果表格内搜索。
  - 支持 **Ctrl+A** 全选、**Ctrl+C** 复制选中行、**Ctrl+Shift+C** 复制选中 IP。
  - 支持 **拖拽文件** 到目标输入框（自动导入 TXT/CSV 目标列表）。
  - 表格列宽可拖拽调整，列顺序可通过拖拽重排。
  - 扫描运行时，配置面板部分控件置灰（防止误操作）。
- **桌面通知**：
  - 扫描完成时弹出系统桌面通知（Windows Toast / macOS Notification Center / Linux D-Bus）。
  - 通知内容包含扫描摘要：发现 X 台存活主机，Y 个开放端口，耗时 Z。
- **系统托盘**：
  - 最小化到系统托盘，右键托盘图标可暂停/恢复/停止扫描。
  - 长扫描任务可在后台运行，托盘图标显示动画进度。

#### 2.4.2 CLI 模式
- **命令行接口**：提供独立的 CLI 子命令，支持在终端/脚本中直接调用所有扫描功能，不启动 GUI。
  ```bash
  # 存活探测
  scantool alive --target 192.168.1.0/24 --mode hybrid --output result.json

  # 端口扫描
  scantool portscan --target 192.168.1.1 --ports top1000 --syn --output ports.csv

  # 全功能扫描（存活 + 端口 + 指纹）
  scantool fullscan --target 10.0.0.0/16 --ports top100 --output-format json
  ```
- CLI 与 GUI 共享同一套扫描引擎，输出结果格式一致。
- CLI 模式进度输出到 stderr，结果输出到 stdout 或指定文件。
- 支持 `--quiet` 静默模式（仅输出结果）和 `--verbose` 详细模式。
- 支持管道组合：`scantool alive -t 10.0.0.0/24 -o - | jq '.hosts[] | .ip'`

#### 2.4.3 配置与持久化
- **全局配置持久化**：用户设置（并发、超时、端口组、主题、语言、输出目录等）保存至本地 JSON 配置文件。
- **扫描配置文件（Profile）**：
  - 将当前所有扫描参数保存为命名配置文件（如"内网快速扫描"、"全端口深度探测"）。
  - 可从配置文件加载扫描参数，支持导入/导出 `.scantool-profile.json` 文件。
  - 内置若干预设配置模板（快速、标准、深度）。
- **MAC 地址厂商库**：内置 IEEE OUI 数据库，支持在线更新。
- **权限检测与提示**：启动时检测是否有原始套接字权限（用于 SYN 扫描），若无则在界面提示并自动降级为 Connect 模式或引导授权。
- **用户偏好记忆**：窗口大小/位置、列宽、排序状态、最后使用的目标等自动记忆。

#### 2.4.4 日志系统
- 使用结构化日志（`log/slog`），分级别：DEBUG / INFO / WARN / ERROR。
- 日志输出位置可配置：仅界面 / 仅文件 / 同时输出。
- 日志文件自动轮转（按日期或大小，默认 10MB 切分，保留 30 天）。
- 底部可展开日志面板，支持按级别过滤和关键字搜索。
- 日志面板支持**实时跟随**（Auto-scroll）和**暂停滚动**以查看历史。

#### 2.4.5 任务调度与队列
- **扫描任务队列**：可排队多个扫描任务（不同目标或不同配置），按顺序或并发执行。
- **定时扫描**：
  - 内置 Cron 式调度器，支持设置周期性扫描（如"每周日凌晨 2:00 全端口扫描 DMZ 网段"）。
  - 定时任务在执行前检查系统是否空闲（可选），避免影响正常工作。
  - 定时任务结果自动保存，并可配置邮件/桌面通知。
- **扫描历史与调度管理**：查看、编辑、删除已配置的定时任务。

#### 2.4.6 结果对比与变更监控
- **会话对比**：选择两个历史会话，自动计算差异：
  - 新增主机 / 消失主机
  - 新增端口 / 关闭端口
  - 服务版本变更
  - 操作系统变更
- 对比结果以双栏视图展示，差异行高亮（绿色新增、红色删除、黄色变更）。
- **基线管理**：可将某次扫描标记为"基线"，后续扫描自动与基线对比并生成变更报告。

#### 2.4.7 报告生成
- **一键报告**：基于当前扫描结果生成格式化报告。
- 报告格式：PDF（内置简单 PDF 生成）、HTML（交互式）、Markdown。
- 报告内容可选包含：扫描概览、主机清单、端口清单、服务分布统计、漏洞风险摘要、变更对比。
- 报告模板可自定义（HTML 模板引擎）。

#### 2.4.8 安全与合规
- **免责声明**：首次启动显示授权使用协议，用户同意后方可进入主界面。协议内容持久化保存（记录同意时间与版本）。
- **输入校验**：所有外部输入（目标 IP、文件内容、指纹文件）严格校验，使用正则 + `net.ParseIP` + `net.ParseCIDR`，防止路径遍历、命令注入。
- **安全导出**：导出文件时不执行任何外部命令，直接通过 Go 库生成内容。
- **敏感信息处理**：日志中可配置脱敏（如 MAC 地址模糊化），导出的结果文件提示用户注意分发范围。
- **锁定模式**：连续操作一定时间后，可自动锁定界面（需输入密码解锁），防止物理接触滥用。

#### 2.4.9 自动更新
- **应用自更新**（可选）：检测 GitHub Release 最新版本，提示用户下载升级。
- **指纹库在线更新**：一键从 GitHub 下载最新 nmap-service-probes / Recog / OUI 库，校验 SHA256 后替换。
- **CVE 库增量更新**：仅下载增量变更部分，节省带宽。
- 更新下载支持断点续传和代理设置。
- 所有更新操作前自动备份当前数据，支持回滚。

#### 2.4.10 国际化 (i18n)
- 界面默认语言：简体中文，支持切换至 English。
- 多语言字符串使用 Go 标准 `golang.org/x/text/message` 或嵌入 JSON 翻译文件。
- 其他语言可由社区贡献翻译文件。

---

### 2.5 辅助工具集（功能四）
**目标**：提供安全工程师日常工作中常用的辅助小工具，提升工具的实用价值。

#### 2.5.1 网络信息面板
- 显示本机所有网卡信息：名称、IP、子网掩码、网关、MAC、DNS 服务器。
- 显示公网出口 IP（通过 STUN 或访问 ifconfig.me 等，可选）。
- 一键复制网卡信息。

#### 2.5.2 IP 计算器
- CIDR ↔ IP 范围互转。
- 计算网段内可用 IP 数量。
- 自动生成 IP 列表并导出。
- 子网划分建议。

#### 2.5.3 编码/解码工具
- 常见编码转换：Base64 / Hex / URL Encode / Punycode。
- Hash 计算：MD5 / SHA1 / SHA256（本地计算，不上传）。
- 时间戳转换。

#### 2.5.4 常用查询
- WHOIS 查询（IP 归属、ASN、注册信息）。
- DNS 查询（A / AAAA / MX / NS / TXT / SOA / CNAME / PTR）。
- 公共 DNS 服务器一键切换测试。

---

## 3. 技术架构 (纯 C/S)

### 3.1 Go 项目代码组织结构
```
scantool/
├── cmd/
│   ├── scantool/          # GUI 桌面应用入口 (main.go)
│   └── scantool-cli/      # CLI 命令行入口 (main.go)
├── internal/
│   ├── engine/            # 扫描引擎核心
│   │   ├── alive/         # 主机存活探测
│   │   ├── portscan/      # 端口扫描
│   │   ├── fingerprint/   # 服务指纹识别
│   │   └── enrich/        # 信息采集插件
│   ├── config/            # 配置管理
│   ├── model/             # 数据模型与类型定义
│   ├── storage/           # 本地持久化（JSON/DB）
│   ├── update/            # 指纹库与应用更新
│   ├── netutil/           # 网络工具函数（IP 解析、速率控制）
│   ├── oui/               # OUI 厂商数据库
│   ├── cve/               # CVE 关联查询
│   └── i18n/              # 国际化
├── gui/                   # GUI 层（基于 Fyne）
│   ├── app.go             # 应用初始化
│   ├── mainwindow.go      # 主窗口
│   ├── panels/            # 各面板组件
│   ├── dialogs/           # 对话框
│   ├── widgets/           # 自定义控件
│   └── theme/             # 主题定义
├── assets/                # 嵌入资源（图标、字体、默认配置）
├── fingerprints/          # 内置指纹库文件（嵌入二进制）
│   ├── nmap-service-probes
│   └── recog/
├── test/                  # 集成测试
│   └── testdata/          # 测试数据
├── docs/                  # 文档
├── build/                 # 构建脚本与平台打包配置
├── go.mod
├── go.sum
├── Makefile               # 构建、测试、打包等任务
└── README.md
```

### 3.2 整体结构
采用**单体桌面应用**架构，前后端均在同一个 Go 进程中，通过事件和回调驱动 UI 更新，无网络服务端口。

```
┌───────────────────────────────────────┐
│           GUI 层 (gui/)               │
│      (Fyne/Gio 原生组件)              │
│      - 窗口、表单、表格、菜单         │
│      - 多标签页、对话框、通知         │
│      - 主题/语言切换                  │
└──────────────┬────────────────────────┘
               │ 事件/回调 + Channel
┌──────────────▼────────────────────────┐
│         应用逻辑层 (internal/)        │
│  - 配置管理 (config/)                 │
│  - 任务调度 (Goroutine Pool + Queue)  │
│  - 扫描控制 (开始/暂停/恢复/停止)     │
│  - 会话管理、历史对比、报告生成       │
│  - 定时任务调度 (Cron)                │
└──────────────┬────────────────────────┘
               │
┌──────────────▼────────────────────────┐
│     扫描引擎核心 (engine/)            │
│  - 主机存活探测 (ICMP/TCP/UDP/ARP/NDP)│
│  - 端口扫描 (SYN/Connect/UDP/SCTP)    │
│  - 指纹匹配引擎 (Nmap + Recog)        │
│  - 信息采集插件系统 (enrich/)         │
│  - 服务枚举 (SMB/SNMP/DB/Docker...)   │
│  - Traceroute 路径追踪                │
│  - CVE 关联引擎 (cve/)                │
└──────────────┬────────────────────────┘
               │
┌──────────────▼────────────────────────┐
│       数据与指纹库 (assets/ + ~/.config/) │
│  - nmap-service-probes                │
│  - Recog XML                          │
│  - OUI 库 (oui.txt)                   │
│  - CVE 精简库 (cve-lite.db)           │
│  - 扫描历史/会话 JSON 文件            │
│  - 用户配置 / 扫描 Profile            │
│  - 日志文件 (轮转)                    │
└───────────────────────────────────────┘
```

### 3.3 关键技术选型
| 组件 | 选用技术/库 | 说明 |
| --- | --- | --- |
| GUI 框架 | **Fyne** (优先推荐) 或 **Gio** | 跨平台原生 Go GUI，无 Web 依赖。Fyne 社区活跃、文档完善 |
| 网络数据包操作 | `gopacket` + `pcap` + `golang.org/x/net/icmp` + `golang.org/x/net/ipv4` + `golang.org/x/net/ipv6` | SYN/ACK 扫描、ARP、ICMP、IPv6 NDP 等原始包构造与捕获 |
| TCP 连接/扫描 | 标准库 `net` + 自构建原始套接字 + `golang.org/x/sys/windows`(Windows raw socket) | TCP Connect / SYN / 自定义 TCP 标志位 |
| 并发模型 | Goroutine + Worker Pool + `rate.Limiter`(令牌桶) + `semaphore.Weighted` | 精细化并发控制与速率限制 |
| 指纹解析 | 自研解析器（正则/状态机）+ `encoding/xml` | 解析 Nmap probe 文件与 Recog XML |
| 配置存储 | `encoding/json` + 本地文件 + Go 1.16+ `embed` | 配置文件 JSON，内置资源嵌入二进制 |
| 结构化日志 | `log/slog` (Go 1.21+ 标准库) | 结构化日志，支持分级、文件轮转 |
| Excel 导出 | `excelize` | 生成 .xlsx 文件 |
| PDF 报告 | `gofpdf` 或 `jung-kurt/gofpdf` | PDF 报告生成 |
| 打包分发 | `go build` + 平台特定包 + Fyne `fyne package` / `fyne-cross` | 跨平台构建 |
| SQLite（可选） | `modernc.org/sqlite` (纯 Go，无 CGO) | 用于 CVE 库、扫描历史索引等大数据量存储 |
| CLI 框架 | `spf13/cobra` 或标准库 `flag` | CLI 模式命令行解析 |
| 桌面通知 | `beeep` 或平台原生通知 | 跨平台桌面通知 |
| 系统托盘 | Fyne 内置 `Systray` 或 `getlantern/systray` | 最小化到系统托盘 |
| 国际化 | `golang.org/x/text/message` | 多语言支持 |

### 3.4 界面交互与数据流
- 用户在 GUI 配置参数后点击开始，应用逻辑层创建扫描任务，启动多个 Goroutine 执行探测。
- 扫描引擎通过 Buffered Channel 将实时结果发送回逻辑层，逻辑层通过 **GUI 线程安全回调**（如 `fyne.Canvas.Refresh()` 或绑定数据）更新列表、表格和状态栏。
- 长时间处理不阻塞 UI，利用 Go 的并发优势，所有网络操作均为非阻塞。
- 右键菜单使用 GUI 库原生的 ContextMenu 实现。
- **结果数据管道**：
  ```
  引擎 Goroutine → buffered chan Result → 批处理合并器
    → (每 100ms 或满 50 条) → GUI 主线程批量更新
  ```
  避免逐条刷新导致 UI 抖动和性能下降。

### 3.5 并发架构设计
```
                    ┌─────────────────┐
                    │   Task Queue    │
                    │  (chan + FIFO)  │
                    └───────┬─────────┘
                            │
              ┌─────────────▼─────────────┐
              │    Scan Controller        │
              │  - Start / Pause / Stop   │
              │  - context.WithCancel     │
              │  - Progress Tracking      │
              └─────────────┬─────────────┘
                            │
            ┌───────────────┼───────────────┐
            │               │               │
    ┌───────▼──────┐ ┌──────▼──────┐ ┌──────▼──────┐
    │ Alive Worker │ │Port Worker  │ │Enrich Worker│
    │    Pool      │ │   Pool      │ │   Pool      │
    │  N goroutines│ │ M goroutines│ │ K goroutines│
    └───────┬──────┘ └──────┬──────┘ └──────┬──────┘
            │               │               │
            └───────────────┼───────────────┘
                            │
              ┌─────────────▼─────────────┐
              │   Result Aggregator       │
              │  - Dedup / Merge          │
              │  - Batch → UI Channel     │
              └───────────────────────────┘
```

---

## 4. 模块设计

### 4.1 配置与目标解析模块
- 负责将用户输入的混合 IP 表达式解析为 IP 范围迭代器（使用 `net` 和自定义 CIDR/范围解析，含 IPv6 支持）。
- 校验配置参数，提供默认值。
- **IP 范围迭代器**实现要点：
  - 使用 Go 1.22+ `net/netip.Addr` 替代旧版 `net.IP`（性能更优、内存更小、支持 IPv6 更好）。
  - 大范围（如 `/8`）使用惰性迭代，不在内存中预先生成全量 IP 列表。
  - 支持排除列表过滤。
  - 支持从文件流式读取目标，避免大文件 OOM。
- **配置 Schema**：
  ```go
  type ScanConfig struct {
      Targets         []string          `json:"targets"`
      ExcludeTargets  []string          `json:"exclude_targets"`
      AliveMethods    []AliveMethod     `json:"alive_methods"`
      AliveConfig     AliveConfig       `json:"alive_config"`
      PortScanType    ScanType          `json:"port_scan_type"`
      Ports           PortSpec          `json:"ports"`
      PortScanConfig  PortScanConfig    `json:"port_scan_config"`
      Fingerprint     FingerprintConfig `json:"fingerprint"`
      EnrichPlugins   []string          `json:"enrich_plugins"`
      OutputFormat    string            `json:"output_format"`
      OutputPath      string            `json:"output_path"`
      MaxConcurrency  int               `json:"max_concurrency"`
  }
  ```

### 4.2 主机存活探测引擎
- 接口：`ScanAlive(ctx context.Context, targets <-chan netip.Addr, config AliveConfig) <-chan AliveResult`
- 根据选择的探测方式创建探测器组合，使用 Worker Pool 并发执行。
- **探测器注册表**：每种探测器实现统一接口：
  ```go
  type AliveProbe interface {
      Name() string
      Probe(ctx context.Context, target netip.Addr) (AliveResult, error)
      Priority() int // 决定探测顺序，ARP > ICMP > TCP > UDP
  }
  ```
- **混合模式逻辑**：
  - 同一 IP 被多个探测器按优先级顺序探测。
  - ARP 命中 → 直接确认存活，跳过后续探测（极速模式）。
  - 混合模式：至少两个探测器确认 → 高置信度存活；单一确认 → 中置信度；全部失败 → 标记离线。
  - 置信度评分公式：`confidence = (成功探测数 / 总探测数) * 100 * 加权系数`。
- 结果结构：
  ```go
  type AliveResult struct {
      IP         netip.Addr
      MAC        net.HardwareAddr
      MACVendor  string
      Hostname   string
      Alive      bool
      Confidence int       // 0-100
      Latency    time.Duration
      TTL        uint8
      Methods    []string  // 命中的探测方式
      Timestamp  time.Time
  }
  ```

### 4.3 信息采集插件系统
- 插件接口：
  ```go
  type EnrichPlugin interface {
      Name() string
      Priority() int
      Enrich(ctx context.Context, target netip.Addr, mac net.HardwareAddr) (HostInfo, error)
      Timeout() time.Duration
  }
  ```
- **内置插件清单**：
  | 插件名 | 采集内容 | 协议/端口 | 权限要求 |
  | --- | --- | --- | --- |
  | ARP Table Lookup | MAC + 厂商 | ARP 缓存 | 本地查询 |
  | Reverse DNS | FQDN | DNS PTR | 网络访问 |
  | NetBIOS Name Service | 计算机名、工作组、MAC | UDP 137 | 无 |
  | LLMNR | 主机名 | UDP 5355 | 无 |
  | mDNS / DNS-SD | .local 名、服务类型 | UDP 5353 | 无 |
  | UPnP SSDP | 设备类型/型号 | UDP 1900 | 无 |
  | SNMP SysInfo | 系统描述/名称/OID | UDP 161 | 需 community |
  | SMB Negotiate | OS 版本、域信息 | TCP 445 | 无 |
  | SSH Banner | SSH 版本及 OS | TCP 22 | 无 |
  | HTTP Banner | Server 头、标题 | TCP 80,443,8080… | 无 |
  | FTP Banner | FTP 服务器版本 | TCP 21 | 无 |
  | SMTP Banner | 邮件服务器版本 | TCP 25,587 | 无 |
  | OS Fingerprint (Passive) | OS 推断 | 综合 | 无 |
  | Traceroute | 网络路径/跳数 | ICMP/UDP/TCP | 视方法 |

- **插件管理器**：
  - 异步调度，按优先级执行（优先级高的插件先完成）。
  - 结果通过 `sync.WaitGroup` + channel 汇聚。
  - 部分插件失败不影响整体结果，超时自动取消。
  - 插件可被用户按需启用/禁用。

### 4.4 端口扫描引擎
- 接口：`ScanPorts(ctx context.Context, targets <-chan netip.Addr, ports []uint16, scanType ScanType) <-chan PortResult`
- 支持多种扫描方式：TCP Connect, TCP SYN, TCP ACK, TCP NULL/FIN/Xmas, TCP Window, TCP Maimon, UDP, SCTP INIT。
- 结果状态枚举：`Open`, `Closed`, `Filtered`, `Open|Filtered`, `Unfiltered`。
- **SYN 扫描实现**：
  - 使用 `gopacket` + `pcap` 构造和发送原始 TCP SYN 包。
  - 监听 BPF 过滤后的响应包（`tcp src port X and tcp[13] & 0x12 != 0`）。
  - 多 Goroutine 并行发送 + 独立 Goroutine 监听收包。
  - 注意：Windows 上需 Npcap/WinPcap，macOS/Linux 需 root 权限。
- **UDP 扫描实现**：
  - 发送应用层探针负载（DNS query / SNMP GetRequest / NTP client req 等）。
  - 监听 ICMP Port Unreachable (Type 3 Code 3) 判断 Closed。
  - 超时无响应标记为 `Open|Filtered`。
- **端口列表生成**：
  - 支持从预定义组、自定义范围、文件导入组合生成。
  - 去重 + 排序 + 打乱（可选，减少 IDS 特征匹配）。

### 4.5 服务识别与指纹匹配
- 订阅端口扫描结果 Channel，对状态为 Open 的端口启动识别子任务。
- **Nmap Probe 引擎**：
  - 加载并解析 `nmap-service-probes` 文件为数据结构。
    - 完整解析 `Exclude`, `Probe`, `match`, `softmatch`, `ports`, `sslports`, `totalwaitms`, `tcpwrappedms`, `rarity`, `fallback` 指令。
  - 匹配流程：
    1. 根据 `ports`/`sslports` 指令初筛候选探针。
    2. 按 `rarity` 升序（低 rarity 优先），依次发送探针。
    3. 读取响应，用正则匹配 `match` 规则。
    4. 若无 `match` 命中，尝试 `softmatch`。
    5. 若无结果，尝试 `fallback` 探针。
    6. 若为 `sslports` 中端口，先完成 TLS 握手。
  - 对 SSL/TLS 服务：
    - 完成 TLS 握手，获取证书链。
    - 提取证书字段：Subject, Issuer, Validity, SAN, Public Key Algorithm, Key Size, Signature Algorithm, Fingerprint (SHA1/SHA256)。
    - 测试支持的 TLS 版本（SSLv3, TLS 1.0-1.3）。
    - 枚举支持的密码套件（可选，较慢，默认禁用）。
- **Recog 辅助**：对于 HTTP 等特定服务，可额外加载 Recog XML 进行二次匹配，提升识别精度。
- **自定义指纹**：
  - 用户可编写 JSON 格式的自定义探针文件：
    ```json
    {
      "probes": [{
        "name": "MyProbe",
        "protocol": "tcp",
        "ports": [12345],
        "payload_hex": "48454c4c4f0d0a",
        "matches": [{
          "pattern": "WELCOME (\\S+)",
          "service": "my-service",
          "version": "$1"
        }]
      }]
    }
    ```
  - 自定义探针优先于内置库匹配。
- **指纹库更新器**：
  - 通过 HTTP(S) 从 GitHub Release 下载最新 `nmap-service-probes` 和 `recog` 包。
  - 支持代理设置、断点续传。
  - 校验 SHA256 后替换应用目录下的库文件。
  - 更新前自动备份当前库（带时间戳），支持一键回滚。
  - 提供手动检查更新按钮和上次更新日期显示。
  - 更新日志展示本次更新的条目数。

### 4.6 GUI 模块 (原生)
- **主窗口**：使用 Fyne 的 `fyne.NewApp` 创建，包含菜单栏（文件、设置、工具、帮助）、工具栏（开始/暂停/停止、更新指纹、导出、新建任务）。
- **配置面板**：左侧边栏，包含目标输入（多行 Entry，支持拖拽导入）、文件导入按钮、黑名单输入、探测方式复选框组（带混合模式推荐标签）、速率滑动条 + 数值输入框、高级设置折叠面板（超时/重试/源网卡选择）、端口组选择器、扫描类型选择等。
- **结果展示**：右侧 `TabContainer` 包含标签页：
  - **存活主机**：表格，列包括复选框、标签色块、IP、MAC、厂商、主机名、OS、设备类型、延迟、置信度、发现方式。支持排序、筛选、自定义列。
  - **端口扫描**：表格，列含 IP、端口、协议、状态、服务、版本、详细信息、TLS。Web 服务行右键菜单。
  - **扫描统计**：饼图（服务分布）、柱状图（端口状态分布）、汇总数字（发现主机数、开放端口数、扫描速率、耗时）、Top 服务排名。
  - **会话管理**：历史会话列表，支持加载、对比、删除、导出。
- **状态栏**：底部 `HBox` 显示发现主机数/总目标数、开放端口数、实时扫描速率（pps）、进度条（含百分比和 ETA）、已用时间、当前任务状态图标。
- **日志面板**：可折叠的 `SplitContainer` 底部，显示结构化日志，支持级别筛选（DEBUG/INFO/WARN/ERROR）和关键字搜索、实时跟随/暂停。
- **主题切换**：通过菜单或设置对话框切换内置亮色/暗色主题，切换即时生效。
- **对话框与通知**：使用 Fyne 的 `dialog` 包显示设置、导出、错误提示、首次启动协议。
- **键盘快捷键**：
  | 快捷键 | 功能 |
  | --- | --- |
  | `Ctrl+Enter` | 开始扫描 |
  | `Escape` | 停止扫描 |
  | `Ctrl+S` | 保存当前会话 |
  | `Ctrl+E` | 导出结果 |
  | `Ctrl+F` | 搜索表格内容 |
  | `Ctrl+A` | 全选 |
  | `Ctrl+C` | 复制选中行 |
  | `Ctrl+Shift+C` | 复制选中 IP |
  | `Ctrl+Q` | 退出程序 |
  | `F5` | 刷新指纹库 |

### 4.7 数据管理与历史记录
- **扫描结果**在内存中维护，同时支持自动保存为 JSON 文件作为历史记录。
- **历史记录管理**：
  - 会话数据存放于 `~/.config/scantool/sessions/` (Linux/macOS) 或 `%APPDATA%\scantool\sessions\` (Windows)。
  - 每个会话为独立文件夹，包含 `config.json`, `alive_results.json`, `port_results.json`, `metadata.json`。
  - 历史记录列表：读取 metadata 展示日期、目标、发现数、配置摘要等。
  - 可双击加载到结果视图（只读模式）或基于该配置发起**重新扫描**。
- **导出功能**：
  - 格式：CSV、JSON、Excel (.xlsx)、HTML 报告、PDF。
  - 导出选项：全量 / 仅存活主机 / 仅端口扫描 / 仅开放端口 / 自定义列。
  - 通过文件保存对话框选择路径。
- **数据清理**：可设置自动清理超过 N 天的历史会话（默认 90 天，可配置）。

### 4.8 CLI 模块
- 使用 `spf13/cobra` 构建命令行接口。
- 子命令：
  - `alive` — 主机存活探测
  - `portscan` — 端口扫描
  - `fullscan` — 全功能扫描（存活 + 端口 + 指纹）
  - `enum` — 服务枚举 (SMB/SNMP/DB)
  - `profile` — 管理扫描配置文件
  - `update` — 更新指纹库 / CVE 库 / OUI 库
  - `version` — 显示版本信息
- CLI 与 GUI 共享 `internal/engine` 扫描引擎，确保结果完全一致。
- CLI 支持 `--output-format json|jsonl|csv|table` 和 `--output -` (stdout)。
- 支持 `--config <path>` 加载扫描配置文件。

---

## 5. 开发规范与注意事项

### 5.1 纯原生 GUI 保证
- 严禁使用 Webview、Electron、Wails、CEF、Lorca 等混合方案。界面必须由 Go 原生渲染（Fyne 基于 OpenGL/Metal/DirectX，无 HTML）。
- 所有 UI 交互逻辑均在 Go 中编写，无 JavaScript 绑定，无本地 HTTP 服务。
- 图标和图片资源使用 Go `embed` 嵌入，无需外部资源文件。

### 5.2 权限与跨平台
- Windows 上原始套接字需安装 Npcap，程序应在启动时检测并引导用户安装（提供下载链接），检测不到时自动禁用 SYN 扫描选项并标注原因。
- Linux/macOS 使用 SYN 扫描需 root 权限，界面应提示并以管理员身份重启或降级为 Connect 模式。
- GUI 框架需确保在主要平台（Windows 10+/11, macOS 11+/12+/13+/14+, Linux X11/Wayland）稳定运行。
- **平台适配清单**：
  | 功能 | Windows | macOS | Linux |
  | --- | --- | --- | --- |
  | TCP Connect | ✅ 标准库 | ✅ 标准库 | ✅ 标准库 |
  | TCP SYN | 需 Npcap | 需 root | 需 root/CAP_NET_RAW |
  | ICMP Ping | 需 ICMP DLL / 特权 | 需 root | 需 root/CAP_NET_RAW |
  | ARP Ping | 需 Npcap | ❌ 不支持 | 需 root |
  | NDP (IPv6) | 需 Npcap | 需 root | 需 root |
  | 系统通知 | ✅ Toast | ✅ Notification Center | ✅ D-Bus |
  | 系统托盘 | ✅ | ✅ | ✅ (需 libappindicator) |
  | 文件关联 | ✅ 注册表 | ✅ Info.plist | ✅ .desktop |

### 5.3 性能与流畅性
- 大量 IP 扫描时，结果更新不能直接在主线程操作 UI，应使用 `fyne.Do()` 或线程安全数据绑定机制，将更新合并到 UI 主循环。
- **批量更新机制**：结果先写入 Buffer Channel → 每 100ms 或累积 50 条 → 通过 `fyne.Do()` 批量刷新 UI。
- 表格数据量大时采用虚拟化加载，Fyne 的 `widget.Table` 已内置按需刷新，性能较好。
- 控制并发避免文件描述符耗尽：
  - Unix 系使用 `syscall.Setrlimit` 提升 fd 上限。
  - Windows 注意 TCP 端口耗尽（`TcpTimedWaitDelay` 注册表调整提示）。
- **内存控制**：大网段扫描时使用流式处理，结果分批写入磁盘而非全量驻留内存。
- 扫描引擎 Goroutine 池大小动态计算：`min(maxConcurrency, runtime.NumCPU() * 1000, ulimit/2)`（受限于 fd 上限）。

### 5.4 错误处理与稳定性
- 网络探针超时、无响应等正常情况不应导致 Goroutine 泄露或 panic，使用 `context.Context` 传播取消信号，`defer recover()` 保护关键 Goroutine。
- 引擎致命错误通过专用 Error Channel 反馈给 UI 显示错误横幅，而非崩溃。
- 所有 Goroutine 必须在 `ctx.Done()` 时退出，使用 `sync.WaitGroup` 确保清理完成（优雅关闭超时 30s 后强制终止）。
- **自动保存与恢复**：扫描过程中每 30 秒自动保存进度快照。若程序异常退出，下次启动可提示恢复未完成的扫描。
- 指纹解析异常（格式错误、编码问题）不应导致扫描中断，应降级跳过并记录 WARN 日志。

### 5.5 指纹库版权
- 在"关于"或帮助页面明确注明 Nmap 和 Recog 的许可证，声明工具仅作集成，用户需遵守相应开源协议。
- Nmap Service Probes：遵循 Nmap Public Source License (NPSL)。
- Rapid7 Recog：遵循 BSD 3-Clause License。
- IEEE OUI 数据库：IEEE 公共数据。
- CVE 数据：MITRE / NVD 公共数据。
- 在线更新功能提供可选择是否加入第三方源，默认仅从官方 GitHub Release 下载。

### 5.6 安全性
- 启动时强制弹出免责声明窗口，要求用户勾选"我已阅读并同意"。
- 免责声明版本化记录：协议版本号 + 用户同意时间戳存入本地配置。
- 所有外部输入严格校验：
  - IP/CIDR 使用 `netip.ParseAddr` / `netip.ParsePrefix` 校验。
  - 文件路径检查防路径遍历（`filepath.Clean` + 前缀检查）。
  - 用户输入的正则和探针内容需沙箱化（限制执行时间 < 1s）。
  - 所有外部文件内容读取时限制大小上限（配置文件 < 10MB，目标文件 < 100MB，指纹文件 < 50MB）。
- 导出文件时直接通过 Go 库生成内容，不执行任何外部命令。
- 日志中敏感信息（MAC、内网 IP）默认不完全脱敏（本工具定位内网使用），但提供可选脱敏开关。

### 5.7 测试策略
- **单元测试**：
  - 核心模块测试覆盖率目标 > 80%。
  - IP 解析器：测试所有输入格式组合。
  - 指纹解析器：使用 Nmap 官方 probes 文件验证解析正确性。
  - 速率限制器：并发安全性测试。
- **集成测试**：
  - 使用 Docker 搭建测试网络（包含 HTTP/SSH/MySQL/Redis 等服务容器）。
  - 自动化扫描流程 E2E 测试。
  - 指纹匹配准确率测试（对比 Nmap 输出）。
- **Mock 与 Stub**：
  - 网络层使用 `net.Pipe` 或接口抽象进行 Mock。
  - 原始套接字操作通过接口隔离，便于单元测试。
- **竞态检测**：CI 中运行 `go test -race`。
- **模糊测试**：对 IP 解析器、指纹匹配器、配置解析器等输入处理模块进行 Fuzz 测试。

### 5.8 构建与发布
- **交叉编译**：
  ```bash
  GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o dist/scantool.exe ./cmd/scantool
  GOOS=darwin  GOARCH=amd64 go build -ldflags="-s -w" -o dist/scantool-darwin ./cmd/scantool
  GOOS=linux   GOARCH=amd64 go build -ldflags="-s -w" -o dist/scantool-linux ./cmd/scantool
  ```
- **版本管理**：使用 Git Tag + `-ldflags "-X main.Version=v1.2.3"` 注入版本号。
- **打包**：
  - Windows: 使用 `fyne package -os windows` 或 NSIS 安装包，携带 Npcap 静默安装器。
  - macOS: `.app` Bundle + DMG 镜像，需签名公证（`codesign` + `notarytool`）。
  - Linux: AppImage / Flatpak / `.deb` / `.rpm`。
- **CI/CD**：GitHub Actions 自动构建、测试、发布多平台二进制包。

### 5.9 编码规范
- 遵循 [Effective Go](https://go.dev/doc/effective_go) 和 [Uber Go Style Guide](https://github.com/uber-go/guide/blob/master/style.md)。
- 包命名：小写、简短、无下划线、无驼峰；仅使用英文字母。
- 导出接口优先，具体类型通过 `New*` 构造函数返回接口。
- Context 作为函数第一个参数，命名为 `ctx`。
- 错误处理：使用 `fmt.Errorf("...: %w", err)` 包装错误链。
- 避免全局变量，使用依赖注入。
- 日志使用 `log/slog`，不混合使用 `fmt.Println`。
- 使用 `gofumpt` 或 `golangci-lint` 强制代码风格一致性。

---

## 6. 界面原型描述（原生组件版）

### 6.1 主窗口布局
```
┌──────────────────────────────────────────────────────────────────────┐
│ 菜单栏: 文件 | 设置 | 工具 | 帮助                                    │
├──────────┬───────────────────────────────────────────────────────────┤
│ 工具栏   │ [▶ 开始扫描] [⏸ 暂停] [⏹ 停止] [📤 导出] [🔄 更新指纹] │
├──────────┴───────────────────────────────────────────────────────────┤
│ ┌─ 左侧配置面板 (可折叠) ──┐ ┌─ 右侧主结果区 ──────────────────────┐ │
│ │                          │ │ ┌─ 存活主机 ─┬─ 端口扫描 ─┬─ 统计 ─┐│ │
│ │ 目标输入:               │ │ │ IP        │端口│状态│服务│版本  ││ │
│ │ ┌──────────────────┐    │ │ │ 10.0.0.1  │ 80 │open│http│2.4.57││ │
│ │ │ 192.168.1.0/24   │    │ │ │ 10.0.0.1  │443 │open│https│...  ││ │
│ │ │ 10.0.0.1-10.0.0.50│   │ │ │ 10.0.0.2  │ 22 │open│ssh │9.3  ││ │
│ │ └──────────────────┘    │ │ │ ...                        ││ │
│ │ [📂导入] [🗑排除列表]   │ │ │                            ││ │
│ │ □ 自动检测本机网段      │ │ └────────────────────────────┘│ │
│ │                          │ │                               │ │
│ │ 探测方式:               │ │                               │ │
│ │ ☑ ICMP Ping  ☑ TCP Ping│ │                               │ │
│ │ ☐ UDP Ping   ☑ ARP Ping│ │                               │ │
│ │ ☑ 混合模式 (推荐)       │ │                               │ │
│ │                          │ │                               │ │
│ │ 端口组: [Top 1000  ▼]  │ │                               │ │
│ │ 扫描方式: [TCP SYN ▼]  │ │                               │ │
│ │                          │ │                               │ │
│ │ 并发: [━━━━━●━━━] 500  │ │                               │ │
│ │ 速率: [━━━━●━━━━] 5000 │ │                               │ │
│ │                          │ │                               │ │
│ │ [▶ 高级设置]            │ │                               │ │
│ │ ┌ 超时/重试/源网卡 ──┐  │ │                               │ │
│ │ │ ...                 │  │ │                               │ │
│ │ └────────────────────┘  │ │                               │ │
│ │                          │ │                               │ │
│ │ [⚡ 开始扫描]           │ │                               │ │
│ └──────────────────────────┘ └───────────────────────────────┘ │
├──────────────────────────────────────────────────────────────────────┤
│ 状态栏: ████████░░░░ 65% | 发现: 15主机 120端口 | 1200pps | 00:03:22│
├──────────────────────────────────────────────────────────────────────┤
│ 日志面板 (可折叠):                                                  │
│ [INFO  2024-01-15 10:30:01] 开始存活探测: 192.168.1.0/24 (256 IPs) │
│ [INFO  2024-01-15 10:30:05] 发现存活主机: 192.168.1.1 (Router)     │
│ [WARN  2024-01-15 10:30:08] 192.168.1.200: ICMP 超时 (3次重试)    │
│ [ERROR 2024-01-15 10:30:10] SYN 扫描失败: 权限不足, 已降级 Connect │
└──────────────────────────────────────────────────────────────────────┘
```

### 6.2 右键菜单
- **存活主机表格右键**：
  - 复制 IP 地址
  - 复制 MAC 地址
  - 复制主机名
  - 复制整行信息
  - ──────────
  - 发送到端口扫描
  - 添加标签...
  - 查看主机详情
  - 网络路径追踪 (Traceroute)
- **端口扫描表格右键（HTTP/HTTPS 行）**：
  - 🌐 在浏览器打开
  - 🌐 在浏览器打开 (指定协议) →
  - 📋 复制 URL
  - 📋 复制 IP:Port
  - 📋 复制服务 Banner
  - ──────────
  - 📄 查看 HTTP 响应预览
  - 🔒 查看 SSL 证书详情
  - 🖼 页面截图 (需配置)
- **端口扫描表格右键（非 HTTP 行）**：
  - 📋 复制 IP:Port
  - 📋 复制服务 Banner
  - ──────────
  - 🔍 指纹调试信息
  - 🗺 网络路径追踪到该主机

### 6.3 菜单栏
- **文件 (Alt+F)**：
  - 新建扫描任务 (Ctrl+N)
  - 保存当前会话 (Ctrl+S)
  - 加载历史会话...
  - 导出结果 (Ctrl+E) →
    - 导出为 CSV...
    - 导出为 JSON...
    - 导出为 Excel...
    - 导出为 HTML 报告...
  - ──────────
  - 退出 (Ctrl+Q)
- **设置 (Alt+S)**：
  - 主题 → 亮色 / 暗色 / 跟随系统
  - 语言 → 简体中文 / English
  - 并发限制...
  - 默认超时与重试...
  - 自定义 OUI 路径...
  - 代理设置...
  - 日志配置...
  - ──────────
  - 管理扫描配置文件...
  - 管理定时扫描任务...
- **工具 (Alt+T)**：
  - 更新指纹库
  - 更新 CVE 库
  - 查看已安装库版本
  - ──────────
  - IP 计算器
  - 编码/解码工具
  - DNS 查询工具
  - ──────────
  - 会话对比工具
- **帮助 (Alt+H)**：
  - 使用指南 (F1)
  - 快捷键参考
  - 检查更新
  - ──────────
  - 关于 (含许可证)

### 6.4 对话框清单
| 对话框 | 触发条件 | 内容 |
| --- | --- | --- |
| 免责声明 | 首次启动 | 协议全文 + "我已阅读并同意"勾选 + [确认] |
| 权限不足提示 | 启动时检测 | 说明缺少的权限 + 降级方案 + [以管理员重启] / [继续降级模式] |
| Npcap 安装引导 | Windows 未检测到 Npcap | 下载链接 + 安装指引（可内嵌下载进度条） |
| 主机详情 | 双击存活主机行 | 全字段展示 + 原始 Banner 文本 |
| HTTP 响应预览 | 右键菜单 | 响应头 + 响应正文（截取前 10KB）+ 渲染预览 |
| SSL 证书查看器 | 右键菜单 | 证书链树 + 各字段详情 + 有效性检查 |
| 会话对比 | 工具菜单 | 双栏视图，差异高亮 |
| 设置 | 菜单 | 分标签页设置各项参数 |
| 扫描配置文件管理 | 设置菜单 | 列表 + 导入/导出/删除 |
| 定时任务管理 | 设置菜单 | Cron 配置 + 目标 + 启用/禁用 |
| 导出 | 菜单 | 格式选择 + 范围选择 + 文件路径 |
| 关于 | 菜单 | 版本号 + 许可证 + 第三方库致谢 |

---

## 7. 开发阶段规划

### Phase 1: 核心引擎 (MVP — 命令行可用)
- [ ] 项目骨架搭建（go mod、目录结构、Makefile）
- [ ] IP 目标解析器（IPv4/IPv6 全格式支持）
- [ ] ICMP/TCP/ARP 存活探测引擎
- [ ] TCP Connect + SYN 端口扫描引擎
- [ ] UDP 端口扫描引擎
- [ ] 基础指纹识别（Nmap probes 解析与匹配）
- [ ] CLI 命令行接口（alive / portscan / fullscan）
- [ ] 配置文件解析与持久化
- [ ] 结构化日志系统
- [ ] 单元测试 + 集成测试

### Phase 2: GUI 桌面应用
- [ ] Fyne 应用初始化 + 主窗口框架
- [ ] 左侧配置面板（所有控件 + 数据绑定）
- [ ] 存活主机结果表格 + 端口扫描结果表格
- [ ] 扫描控制（开始/暂停/停止 + 进度更新）
- [ ] 批量 UI 更新机制
- [ ] 右键菜单实现
- [ ] 主机详情对话框
- [ ] 导出功能（CSV/JSON/Excel/HTML）
- [ ] 主题切换（亮色/暗色）
- [ ] 免责声明对话框
- [ ] 日志面板

### Phase 3: 高级功能
- [ ] 信息采集插件系统（NetBIOS、mDNS、UPnP、SNMP、SMB 等）
- [ ] SSL/TLS 证书深度分析
- [ ] HTTP 响应预览面板
- [ ] 扫描会话管理（保存/加载/删除/对比）
- [ ] 扫描配置文件（Profile）系统
- [ ] 基线管理与变更检测
- [ ] 定时任务调度（Cron）
- [ ] 桌面通知 + 系统托盘

### Phase 4: 增强与优化
- [ ] CVE 关联提示模块
- [ ] CVE 库离线数据 + 增量更新
- [ ] 网络路径追踪（Traceroute）
- [ ] 自定义指纹规则支持
- [ ] 指纹库在线更新（断点续传 + 校验 + 备份）
- [ ] 辅助工具集（IP 计算器、DNS 查询、编码工具）
- [ ] 报告生成（PDF）
- [ ] 国际化 (i18n) 框架 + English 翻译
- [ ] 性能优化（大规模扫描压测 + 调优）
- [ ] 应用自动更新机制

### Phase 5: 打磨与发布
- [ ] 全平台兼容性测试（Win10/11, macOS 11-14, Ubuntu 22/24, Debian 12）
- [ ] 安全审计（依赖扫描、输入 Fuzz、竞态检测）
- [ ] 文档完善（用户手册、开发者文档、FAQ）
- [ ] 各平台打包脚本（.exe/.msi, .app/.dmg, .deb/.rpm/AppImage）
- [ ] CI/CD 流水线（GitHub Actions）
- [ ] 公测与反馈收集

---

## 8. 风险与缓解

| 风险 | 影响 | 缓解措施 |
| --- | --- | --- |
| Fyne GUI 在特定平台（尤其是 Wayland）不稳定 | 高 | 预留 Gio 作为备选 GUI 框架；内部分离 GUI 层与逻辑层便于替换 |
| 原始套接字操作在 Windows 上受限 | 中 | 明确依赖 Npcap；提供 Connect 降级方案；引导安装流程 |
| Nmap probes 文件格式随版本变化 | 中 | 解析器支持多版本格式；锁定已知兼容版本；单元测试覆盖 |
| 大规模扫描 (>10000 IP) 性能瓶颈 | 中 | 流式处理、内存控制、分片执行；平台 fd 上限自动调整 |
| macOS 签名公证复杂 | 低 | 文档化流程；考虑先发布未公证版本并附手动安装说明 |
| IPv6 部分功能平台支持不一致 | 中 | 按平台特性分级支持；交互界面标明平台限制 |
| 第三方库 API 变更 | 低 | 锁定依赖版本 (go.sum)；定期更新兼容性测试 |
| 法律/合规风险 | 高 | 免责声明 + 授权协议；工具仅做信息探测不做利用；文档明确声明 |
| CVE 库数据量过大 | 中 | 仅包含最近 5 年 + CVSS >= 7.0 的精简库；支持增量更新 |

---

## 附录 A: 依赖库清单

| 库 | 版本 (建议) | 用途 | License |
| --- | --- | --- | --- |
| `fyne.io/fyne/v2` | v2.5+ | GUI 框架 | BSD-3 |
| `github.com/google/gopacket` | latest | 网络包构造/捕获 | BSD-3 |
| `golang.org/x/net` | latest | ICMP, IPv4, IPv6 扩展 | BSD-3 |
| `golang.org/x/sys` | latest | 系统调用（权限、fd 限制） | BSD-3 |
| `golang.org/x/text` | latest | 国际化 | BSD-3 |
| `github.com/spf13/cobra` | latest | CLI 框架 | Apache-2.0 |
| `github.com/xuri/excelize/v2` | latest | Excel 导出 | BSD-3 |
| `github.com/jung-kurt/gofpdf` | latest | PDF 生成 | MIT |
| `modernc.org/sqlite` | latest | 纯 Go SQLite (CVE 库) | BSD-3 |
| `github.com/gen2brain/beeep` | latest | 桌面通知 | BSD-3 |
| `github.com/getlantern/systray` | latest | 系统托盘 | Apache-2.0 |
| `github.com/rs/zerolog` | (备选) | 结构化日志 | MIT |

## 附录 B: 数据存储路径

| 操作系统 | 配置路径 | 数据路径 |
| --- | --- | --- |
| Windows | `%APPDATA%\scantool\` | `%APPDATA%\scantool\` |
| macOS | `~/Library/Application Support/scantool/` | `~/Library/Application Support/scantool/` |
| Linux | `~/.config/scantool/` | `~/.local/share/scantool/` |

内嵌资源（图标、字体、默认指纹库）通过 `//go:embed` 编译进二进制，无需外部文件。

## 附录 C: 术语表

| 缩写/术语 | 全称 |
| --- | --- |
| CIDR | Classless Inter-Domain Routing |
| OUI | Organizationally Unique Identifier |
| NDP | Neighbor Discovery Protocol (IPv6) |
| LLMNR | Link-Local Multicast Name Resolution |
| mDNS | Multicast DNS |
| SSDP | Simple Service Discovery Protocol |
| UPnP | Universal Plug and Play |
| SCTP | Stream Control Transmission Protocol |
| CVE | Common Vulnerabilities and Exposures |
| CPE | Common Platform Enumeration |
| NPSL | Nmap Public Source License |
| BPF | Berkeley Packet Filter |
| PPS | Packets Per Second |
| ETA | Estimated Time of Arrival |
| SAN | Subject Alternative Name |
