# mqttproxy

通过 MQTT 中继 TCP 的命令行代理。一个 Go 二进制同时提供客户端、出口端和本地开发 Broker；无需 JSON 配置或隧道证书。

```text
应用 → SOCKS5 / HTTP CONNECT → client → MQTT Broker → server → 目标 TCP
                                  └─ UUID 认证 + AES-GCM 隧道 ─┘
```

- 支持 SOCKS5 CONNECT、HTTP 正向代理、HTTPS CONNECT、IPv4/IPv6 目标和出口端域名解析。
- 默认采用 Noise PSK 握手与 AES-256-GCM；不再使用客户端与出口之间的 TLS/mTLS。
- 双端必须提供同一个随机 UUIDv4；MQTT Broker 用户名、密码独立配置。
- UUID 自动派生 Topic 前缀，避免与 Broker 上其他业务混用命名空间。
- `--no-encryption` 显式关闭业务数据加密，仍保留 UUID 认证与 GMAC 完整性校验。
- 保留 yamux，默认启用 MQTT 小帧合并与 2 MiB 在途字节窗口。

这是 TCP 应用代理，不是 TUN/VPN；不支持 UDP、SOCKS BIND、QUIC/HTTP3。HTTP Upgrade 请走 SOCKS5 或 CONNECT。客户端本地入口不提供账号认证，因此强制只监听数字形式的 loopback IP。

## 构建与检查

使用 Go 1.26.11 或兼容的新版本，依赖版本与校验值固定在 `go.mod`、`go.sum`。

### GitHub 自动构建

推送到 `main`、向 `main` 提交 Pull Request 或在 [Actions](https://github.com/christarcher/mqtt-tunnel/actions/workflows/build.yml) 中手动运行 `Build`，都会执行 `go vet`、race 测试并编译 Linux、Windows、macOS（`darwin`）的 amd64/arm64 二进制。Go 版本自动读取 `go.mod`。

构建成功后，在对应 Actions 运行页面的 **Artifacts** 下载 `mqttproxy-<系统>-<架构>`，解压 Artifact 后再解压其中的 `.tar.gz` 或 `.zip`。压缩包包含可执行文件、README、第三方许可声明及源码链接，Artifacts 保留 30 天。

推送 `v` 开头的版本标签（例如 `v2.0.0`）会执行相同检查和编译，并自动在 [Releases](https://github.com/christarcher/mqtt-tunnel/releases) 发布六个平台的压缩包及 `SHA256SUMS` 校验文件。创建和推送标签时，将下面的示例版本替换为实际版本：

```sh
git tag v2.0.0
git push origin v2.0.0
```

### 本地构建

```sh
go mod download
go build -trimpath -o mqttproxy ./cmd/mqttproxy
go test -count=1 -timeout 180s ./...
go test -race -count=1 -timeout 180s ./...
go vet ./...
./mqttproxy --help
```

测试包含加密/明文两种模式、双向大数据、并发与背压、MQTT 密码认证、错误 UUID/模式拒绝、record 篡改/重放/截断、重密钥、Broker 重启重连、HTTP CONNECT/half-close、流式响应头及截断响应、建流取消。

交付前已通过 race 测试、`go vet`，以及 UUID、record、MQTT frame 各 5 秒的有限 fuzz 检查。另用真实二进制启动认证 Broker、出口与客户端，在两种模式下分别完成 SOCKS5、HTTP、CONNECT 上传/下载和四并发校验，共 20 个每次 2 MiB 的请求；上传校验 SHA-256，下载逐字节比对，退出后确认测试进程与监听端口清理。这些是功能验证，不是新版吞吐基准或安全审计。

## 快速部署

以下 `mqtt.example.com` 是保留示例域名，需要替换成自己的 Broker。Broker 必须允许 MQTT 3.1.1、QoS 0 和下文列出的 Topic 订阅/发布；MQTT 端口必须显式填写。客户端和出口端都主动连接 Broker，出口端不需要对公网开放代理监听端口。

### 1. 生成共享密码

```sh
./mqttproxy uuid
```

将生成的 UUID 安全地复制到两端。必须共享同一个值，不要在两台机器分别生成。只接受 `8-4-4-4-12` 连字符格式的 UUIDv4（大小写均可），拒绝普通字符串、其他 UUID 版本和错误 variant；明文模式也不例外。

### 2. 启动出口端

把 `<同一个随机UUIDv4>` 替换为实际生成值。Broker 无需认证时，省略两个 `--mqtt-*` 参数。

```sh
./mqttproxy server \
  --broker tcp://mqtt.example.com:1883 \
  --password '<同一个随机UUIDv4>' \
  --mqtt-username 'proxy-server' \
  --mqtt-password '<Broker为出口账号分配的密码>' \
  --allowed-ports 80,443
```

### 3. 启动客户端

```sh
./mqttproxy client \
  --broker tcp://mqtt.example.com:1883 \
  --password '<同一个随机UUIDv4>' \
  --mqtt-username 'proxy-client' \
  --mqtt-password '<Broker为客户端账号分配的密码>' \
  --socks-listen 127.0.0.1:1080 \
  --http-listen 127.0.0.1:8080
```

应用选择 SOCKS5 `127.0.0.1:1080` 或 HTTP 代理 `127.0.0.1:8080`；需要出口解析域名时，开启应用的 SOCKS 远端 DNS 选项（例如 curl 的 `--socks5-hostname`）。只有应用发出域名而非本地解析后的 IP，才能把解析交给出口。

日志出现 `ready` / `edge` 表示客户端完成隧道握手。`ready` / `exit` 仅表示出口已连接 Broker 并等待客户端。使用 SIGINT/SIGTERM 停止程序。

### 避免把密码直接放在 argv

`--password` 和 `--mqtt-password` 可能暴露在进程列表、脚本或 shell 历史中。也可以明确指定环境变量名；程序不隐式读取任何密码变量。

```sh
./mqttproxy server \
  --broker ssl://mqtt.example.com:8883 \
  --password-env PROXY_UUID \
  --mqtt-username proxy-server \
  --mqtt-password-env BROKER_PASSWORD
```

由进程管理器或受保护的启动环境设置这两个变量；客户端以相同方式读取同一个 `PROXY_UUID`，但可使用自己的 Broker 账号。环境变量并非秘密保险箱，同权限进程/管理员仍可能读取；不要提交 `.env` 或凭据文件。同一种密码的 argv 与 env 选项不能同时使用，显式选择的变量必须存在且非空。

### 明文对照模式

在客户端和出口端的启动参数中**同时**增加：

```sh
--no-encryption
```

此时目标地址和业务载荷在 MQTT 消息中可见，但 UUID 握手认证、方向独立序号和 GMAC 完整性校验仍然工作。它不是“完全没有密码学开销”的基线。两端模式不一致时握手失败，不会自动降级。目标网站自己的 HTTPS 不会被去掉。

### 本地开发 Broker

内置 Broker 仅用于开发，不能绑定公网地址：

```sh
./mqttproxy broker --listen 127.0.0.1:18883 \
  --mqtt-username dev \
  --mqtt-password-env BROKER_PASSWORD
```

将两端 `--broker` 改成 `tcp://127.0.0.1:18883`，使用相应开发账号。完全省略认证参数可启动无认证的 loopback Broker；指定账号时必须同时提供非空密码。它不是生产 Broker 管理界面，不持久化账户、不替代生产 ACL。

## 参数速查

`client --help`、`server --help` 可查看完整帮助。所有配置通过命名参数传入，不接受额外位置参数。

### client / server 通用

| 参数 | 默认 / 含义 |
| --- | --- |
| `--broker` | 必填，`tcp://host:port` 或 `ssl://host:port`，不支持 URL 内嵌密码、路径或查询 |
| `--password` | 必填的共享随机 UUIDv4，可用 `--password-env` 替代 |
| `--password-env` | 存放 UUID 的环境变量名 |
| `--mqtt-username` | Broker 用户名，默认空 |
| `--mqtt-password` | Broker 密码，默认空；不限制为 UUID；提供密码时必须有用户名 |
| `--mqtt-password-env` | 存放 Broker 密码的环境变量名 |
| `--no-encryption` | 默认关闭此选项，即默认加密；两端必须一致 |
| `--max-streams` | 64，范围 1–1024；客户端活动代理处理/建流限额，出口进程全局业务流限额 |
| `--stream-window` | 1048576 字节，范围 262144–16777216；每条 yamux 流的接收窗口上限 |
| `--dial-timeout` | 15 秒，范围 1–300；隧道握手/代理建流与目标拨号限时；MQTT 自身有独立限时 |
| `--idle-timeout` | 300 秒，范围 1–86400；业务 TCP 空闲限时 |
| `--debug` | 开启诊断日志，不记录密码值 |

### client 专用

| 参数 | 默认 / 含义 |
| --- | --- |
| `--socks-listen` | `127.0.0.1:1080`；`--socks-listen=''` 禁用 |
| `--http-listen` | `127.0.0.1:8080`；`--http-listen=''` 禁用 |

至少保留一种入口；支持 `[::1]:端口`，不接受 `localhost`、`0.0.0.0` 或公网绑定。其他本机用户也可能访问无认证的 loopback 入口。

### server 专用

| 参数 | 默认 / 含义 |
| --- | --- |
| `--allowed-ports` | `80,443`；逗号分隔的目标 TCP 端口，不是 Broker 端口 |
| `--allow-private` | 默认 false；允许私网/loopback 等非公网目标，只用于明确授权的内网或本地测试 |
| `--max-tunnels` | 4，范围 1–32；此出口 MQTT client 接受的隧道数，不是客户端连接池大小 |

默认校验 DNS 返回的全部地址，再连接已批准的 IP，阻止私网目标和常见保留地址。容器网络、内网网站、本机测试服务需要显式允许私网并开放相应目标端口。不要为了排查普通连通性而随意打开私网访问。

## UUID、加密与 Topic

### 认证与密钥

- `mqttproxy uuid` 使用 `crypto/rand` 生成 UUIDv4，有 122 个随机位。格式校验无法证明手工输入的 UUID 确实随机；不要使用固定示例 UUID、计数器或可预测生成器。
- 标准 HKDF-SHA256 用两个不同的 label 独立派生 32 字节 PSK 与公开 Topic 命名空间：`mqttproxy/v2/noise-psk`、`mqttproxy/v2/topic-prefix`。这不是弱口令拉伸，也不会把 122 位熵变成 256 位熵。
- `github.com/flynn/noise` 实现 `Noise_NNpsk0_25519_AESGCM_SHA256` 握手，使用临时 X25519、UUID 派生 PSK、SHA-256 和 AES-256-GCM。不是自制“裸 AES + 固定 IV”。
- 握手绑定协议版本、Topic 前缀与加密模式；客户端还发送受保护的确认消息，出口确认新会话后才接受 yamux 流。
- 双方向独立会话密钥与序号，record 最大 32 KiB，认证长度与内容，每 65536 个 record 重密钥且不重置 nonce；认证失败/截断关闭连接。
- 默认模式隐藏业务载荷，明文模式将长度与载荷纳入 GMAC 认证。MQTT Topic、方向、长度、时序仍可观察；Broker/网络可以丢弃消息或中断连接，认证不提供抗拒绝服务保证。
- 握手由成熟协议库实现，但本项目的流封装及明文 GMAC record 尚未经过独立安全审计，不应宣传为已审计产品。

UUID 是共享身份，而非每人一张证书。持有同一个 UUID 的任何人都可作为该身份的客户端或出口端；不同用户需要隔离/独立撤销时，使用不同 UUID 与独立出口进程/ACL。更换 UUID 会更换 Topic，双方必须同步修改。

### Topic 与 Broker ACL

```sh
./mqttproxy topic --password-env PROXY_UUID
```

输出格式为 `mqttproxy/v2/<64位十六进制命名空间>`。它不是秘密 PSK 的十六进制值，也不包含原始 UUID。设输出为 `PREFIX`：

| 身份 | 允许发布 | 允许订阅 |
| --- | --- | --- |
| client | `PREFIX/up/+` | `PREFIX/down/+` |
| server | `PREFIX/down/+` | `PREFIX/up/+` |

`+` 是一层 MQTT 通配符；实际发布主题末尾是随机 32 位十六进制隧道 ID。均使用 QoS 0、clean session、retain=false。配置 Broker 的最大 MQTT 消息大小应至少容纳 16 KiB 数据帧、帧头和 MQTT/Topic 开销（例如 32 KiB）。

Topic 派生主要用于命名隔离，不代替 Broker 认证与 ACL，也不是隐藏密码的访问控制。不要向无关账号授权读写该前缀。共享 UUID 的多个客户端会订阅同一前缀，按各自隧道 ID 过滤；不具备独立用户权限隔离。不要在同一个 UUID 命名空间同时运行多个出口端：普通通配订阅会重复接收，并不是负载均衡。

### TLS 的范围

客户端与出口端的旧证书 TLS 已移除，不需要 CA、证书或私钥文件。为了连接现有的 TLS Broker，仍支持 `ssl://`，它使用系统信任根和标准服务器证书验证，不能跳过验证，也没有自定义证书路径参数。`tcp://` 不加密 MQTT CONNECT，所以 Broker 账号密码不受隧道 AES 保护。网站的 HTTPS 仍由应用与目标网站端到端处理。

## 运行边界与性能

- 当前每个进程只有一个 MQTT client，客户端只有一个活动 yamux 隧道。多个业务流共享这条 MQTT TCP；多个 Topic 不能消除底层 TCP 队头阻塞。
- `--max-streams` 与 `--max-tunnels` 是资源限额，不会自动扩容为多通道池。没有自动 BDP 窗口、动态 RTO、UDP 或透明代理。
- 自定义 MQTT 字节流用累计 ACK、重传、顺序接收和背压保证正常链路中的可靠传输。默认最多 2 MiB 在途数据/接收缓冲及 8192 帧；只合并尚未发送的尾帧，合包等待约 200 微秒。调大 yamux 的 `--stream-window` 不会调大 MQTT 层窗口。
- Broker/隧道断线后自动退避重连，但已有业务 TCP 不会恢复；应用需重新连接。启动握手未完成时本地代理会返回连接失败，不会悄悄绕过代理直连。
- 单核机器同时运行 Broker 与出口时，增加通道不增加 CPU 总预算。多人场景除了吞吐，还应观察短请求延迟、公平性、内存和 Broker 消息速率。
- 此版协议为 v2，与旧证书 TLS/实验明文版不兼容；客户端和出口必须一起升级，旧 JSON/PKI 初始化命令不再使用。

## 历史测速：直连与代理

**以下全部是此前 TLS/明文实验实现的数据，不是当前 Noise/AES-GCM 版的公网实测。** 历史“明文”跳过了隧道认证和加密，与当前仍有认证/GMAC 的 `--no-encryption` 不同，不能据此推算本版 AES 的开销或收益。

单位为 Mbps（十进制兆比特/秒），四并发列是四条业务 TCP 的聚合速率；展示成功正式样本的中位数。直连前后两组样本合并后取中位数，不是两个中位数再平均。

表格名称：

- 基线：旧传输路径；优化：合包/在途字节窗口实验路径。
- TLS / 明文：旧隧道的加密模式，不是目标网站是否 HTTPS。
- 通道 1 / 4：MQTT 隧道通道数；与“四并发业务 TCP”不是同一概念。
- 四通道实验通过四对独立进程实现，不表示当前程序已实现内部连接池。
- 环境 A/B 只区分两组机器环境；同机 Broker 表示客户端、出口与 Broker 同机，远端 Broker 表示客户端与出口同机但 Broker 远端；跨主机明确表示客户端异机、Broker 与出口同机。

### 1. Cloudflare，环境 A

下载每批 8 MiB，上传每批 4 MiB，三轮；168 批正式测试全部成功。预试验中的 HTTP 拒绝未混入结果。

| 路径/配置 | 单下载 | 四下载 | 单上传 | 四上传 |
| --- | ---: | ---: | ---: | ---: |
| 直连 | 345.83 | 316.47 | 201.97 | 142.77 |
| 同机 Broker / 基线 TLS / 通道 1 | 230.83 | 218.94 | 180.49 | 130.65 |
| 同机 Broker / 基线明文 / 通道 1 | 309.04 | 251.90 | 164.26 | 159.04 |
| 同机 Broker / 优化 TLS / 通道 1 | 229.22 | 241.41 | 180.79 | 130.09 |
| 同机 Broker / 优化 TLS / 通道 4 | 275.67 | 235.32 | 142.02 | 129.89 |
| 同机 Broker / 优化明文 / 通道 1 | 249.85 | 265.14 | 129.68 | 84.94 |
| 同机 Broker / 优化明文 / 通道 4 | 267.57 | 242.24 | 88.04 | 109.84 |
| 远端 Broker / 基线 TLS / 通道 1 | 42.77 | 42.90 | 44.90 | 41.45 |
| 远端 Broker / 基线明文 / 通道 1 | 42.85 | 42.14 | 41.52 | 40.15 |
| 远端 Broker / 优化 TLS / 通道 1 | 43.40 | 39.56 | 40.97 | 35.06 |
| 远端 Broker / 优化 TLS / 通道 4 | 42.80 | 39.93 | 45.11 | 41.59 |
| 远端 Broker / 优化明文 / 通道 1 | 44.00 | 39.11 | 44.02 | 32.74 |
| 远端 Broker / 优化明文 / 通道 4 | 42.20 | 40.89 | 43.18 | 38.48 |

### 2. Cloudflare，环境 B

与上一组相同的数据量与三轮矩阵；168 批全部成功。

| 路径/配置 | 单下载 | 四下载 | 单上传 | 四上传 |
| --- | ---: | ---: | ---: | ---: |
| 直连 | 624.52 | 247.01 | 142.57 | 110.36 |
| 同机 Broker / 基线 TLS / 通道 1 | 166.18 | 105.95 | 124.57 | 83.38 |
| 同机 Broker / 基线明文 / 通道 1 | 164.79 | 138.50 | 142.76 | 95.42 |
| 同机 Broker / 优化 TLS / 通道 1 | 173.80 | 123.59 | 142.88 | 101.86 |
| 同机 Broker / 优化 TLS / 通道 4 | 146.98 | 100.98 | 117.40 | 62.64 |
| 同机 Broker / 优化明文 / 通道 1 | 177.25 | 110.34 | 125.86 | 97.04 |
| 同机 Broker / 优化明文 / 通道 4 | 140.26 | 99.47 | 119.48 | 72.00 |
| 远端 Broker / 基线 TLS / 通道 1 | 21.33 | 35.11 | 29.98 | 30.31 |
| 远端 Broker / 基线明文 / 通道 1 | 30.57 | 33.72 | 27.29 | 25.65 |
| 远端 Broker / 优化 TLS / 通道 1 | 31.35 | 34.73 | 30.34 | 25.06 |
| 远端 Broker / 优化 TLS / 通道 4 | 21.98 | 25.24 | 20.40 | 14.52 |
| 远端 Broker / 优化明文 / 通道 1 | 32.51 | 34.57 | 22.15 | 16.84 |
| 远端 Broker / 优化明文 / 通道 4 | 19.95 | 24.97 | 23.65 | 15.82 |

### 3. Cloudflare，环境 A 同期复测

下载 8 MiB、上传 4 MiB，三轮；72 批全部成功。

| 路径/配置 | 单下载 | 四下载 | 单上传 | 四上传 |
| --- | ---: | ---: | ---: | ---: |
| 直连 | 397.12 | 321.43 | 156.17 | 151.29 |
| 同机 Broker / 基线 TLS / 通道 1 | 265.01 | 224.40 | 193.88 | 148.33 |
| 同机 Broker / 基线明文 / 通道 1 | 306.22 | 263.55 | 177.46 | 156.34 |
| 远端 Broker / 基线 TLS / 通道 1 | 43.17 | 42.93 | 44.27 | 42.96 |
| 远端 Broker / 基线明文 / 通道 1 | 42.82 | 41.99 | 43.96 | 35.19 |

### 4. Cloudflare，跨主机

客户端异机，Broker 与出口同机。下载 8 MiB、上传 4 MiB，三轮；96 批全部成功。

| 配置 | 单下载 | 四下载 | 单上传 | 四上传 |
| --- | ---: | ---: | ---: | ---: |
| 直连 | 344.43 | 259.49 | 168.48 | 98.18 |
| 代理 / 基线 TLS / 通道 1 | 177.07 | 168.72 | 130.67 | 132.50 |
| 代理 / 基线明文 / 通道 1 | 192.90 | 206.16 | 143.28 | 103.75 |
| 代理 / 优化 TLS / 通道 1 | 178.93 | 194.27 | 146.47 | 111.95 |
| 代理 / 优化 TLS / 通道 4 | 181.58 | 169.19 | 145.69 | 66.52 |
| 代理 / 优化明文 / 通道 1 | 182.71 | 212.39 | 154.62 | 98.94 |
| 代理 / 优化明文 / 通道 4 | 184.13 | 196.43 | 117.76 | 93.87 |

### 5. Speedtest 节点持久 TCP，128 MiB

跨主机代理；节点来自 Speedtest 配置接口，使用节点的传统 HTTP 测速接口，不是官方 Ookla 自适应算法。每批正式有效载荷总量 128 MiB，单/四连接，三轮；48 批全部成功。每连接同方向预热 4 MiB，再在同一 TCP 上连续发送 4 MiB Range GET/POST，不重连。

| 配置 | 单下载 | 四下载 | 单上传 | 四上传 |
| --- | ---: | ---: | ---: | ---: |
| 直连 | 903.20 | 1880.69 | 394.00 | 1277.23 |
| 代理 / 基线 TLS / 通道 1 | 274.95 | 287.53 | 223.33 | 246.74 |
| 代理 / 基线明文 / 通道 1 | 335.37 | 376.17 | 280.88 | 370.09 |
| 代理 / 优化明文 / 通道 1 | 364.73 | 431.48 | 279.19 | 441.27 |

### 6. Speedtest 节点持久 TCP，256 MiB

同样的跨主机拓扑与持久请求方式，每批总量增至 256 MiB，两轮；32 批全部成功。此组同步进行 CPU/网络诊断，正式采样排除所有连接的预热阶段。

| 配置 | 单下载 | 四下载 | 单上传 | 四上传 |
| --- | ---: | ---: | ---: | ---: |
| 直连 | 1510.20 | 1469.30 | 495.70 | 1497.44 |
| 代理 / 基线 TLS / 通道 1 | 265.71 | 284.73 | 245.02 | 307.09 |
| 代理 / 基线明文 / 通道 1 | 320.70 | 359.84 | 270.14 | 388.24 |
| 代理 / 优化明文 / 通道 1 | 385.28 | 458.05 | 316.21 | 531.17 |

### 如何解读

1. 同一实验内比较直连与代理；不要跨环境、跨目标、跨时间段相除后当成固定代理损耗。
2. Cloudflare 短请求与 Speedtest 持久 TCP 的目标、协议和数据量不同，差异不能全部归因于长连接。外部服务波动也会导致代理样本偶尔高于直连中位数。
3. 无加密、多通道或合包并不保证每个场景更快。持久 TCP 测试里优化明文代理的四并发收益较明显，但不代表无限并发能线性扩展。
4. 256 MiB 诊断支持 Broker 与出口同处单核主机时，四并发主要受服务器处理预算制约；单连接上传仍有 CPU 余量，不能把所有差距都归咎于 CPU 或 yamux。
5. 持久下载校验长度与 SHA-256；传统 Speedtest 上传由节点返回接收字节计数确认，并非服务端 SHA-256 校验。成功只代表该测试的验证条件满足，不是长期稳定性保证。
6. 当前 v2 已做本地功能/安全回归，但尚未完成对应的公网性能矩阵；本表不能作为当前 AES 版的性能承诺。

## 继续开发与分发

源码按构建依赖、MQTT 传输、安全通道、代理、CLI、文档分别提交。若拿到的是包含 `mqttproxy.bundle` 的源码包，可恢复完整 Git 历史：

```sh
git clone mqttproxy.bundle mqttproxy-work
cd mqttproxy-work
git log --oneline
```

主项目的开源许可证尚待作者选定，不能把随附的 `THIRD_PARTY_NOTICES.txt` 当作主项目授权。公开发布前请补充确认后的 `LICENSE`。第三方组件保留其各自许可证，源码版本见 `go.mod`；执行 `go mod download` 后可在 `go env GOMODCACHE` 指定目录获得对应源码，包括 yamux 的 MPL-2.0 覆盖文件。发布包中的二进制应与这些声明一同分发。
