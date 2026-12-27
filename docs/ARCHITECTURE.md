# 混合异构 P2P 自治覆盖网络（Overlay Network）架构与协议规范

本文档给出本仓库当前实现所遵循的线级协议与实际工程行为，涵盖三类异构节点（Lighthouse、浏览器 Browser Peer、Go Native Peer）、20 字节固定路由头、1200 Bytes MTU 红线、0-RTT 先中继后打洞无感热切换、真实 ChaCha20-Poly1305 E2EE、带内压缩信令、Pion WebRTC 应答端与浏览器 Web Worker 三级背压阀门。

## 1. 字节级报文规范（1200 Bytes MTU 红线）

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Magic (0xA5) | Ver(4)|Type(4)|      TTL      |     Flags     |  (4 Bytes)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Source NodeID                         |
|                           (64-bit)                            |  (8 Bytes)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Destination NodeID                      |
|                           (64-bit)                            |  (8 Bytes)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Payload (Max 1180 Bytes)                  |
|        (KCP frame 24B hdr + <=1140B data, encrypted)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- 外层路由头固定 `20 Bytes`：`pkg/overlay/header.go` 与 `web-sdk/kcp-engine.js` 字节级一致。`NodeID` 为 64 位（Ed25519 公钥 SHA-256 前 8 字节，或调用方指定的 16 位十六进制 ID）。
- `Flags`：`FlagEncrypted=1<<0`、`FlagRelayed=1<<1`、`FlagPong=1<<2`、`FlagCompressed=1<<3`。
- `PacketType`：`KCP_DATA=0x1`（KCP ARQ + E2EE）、`UNRELIABLE_DATA=0x2`（跳过 KCP 的实时数据报）、`SIGNALING=0x3`（压缩 SDP/ICE/探测信令）、`PING_PONG=0x4`（RTT 探测与 NAT 保活）、`ROUTE_GOSSIP=0x5`。
- 单包总长严格 `<= 1200` 字节；`MaxOverlayPayload = 1180`，`MaxKCPUserPayload (MSS) = 1180 - 24 - 16 = 1140`。
- **零拷贝中继**：Native SuperNode 调用 `overlay.DecrementTTLInPlace(rawPacket)` 原地递减 `TTL`（`TTL<=1` 丢弃）并置位 `FlagRelayed`，直接写入下一跳 Raw UDP 或 Pion DataChannel，不拷贝载荷、不解密内部数据。`Router.ForwardOrDeliverFrom` 不会把包从到达链路原路弹回；叶子节点（Browser / 非 SuperNode）拒绝转发。
- **中继限流**：`RelayRateLimiter` 为每源 NodeID 独立令牌桶（默认 `500 KB/s`、突发 `100 KB`，32 分片锁）。

## 2. 端到端加密（E2EE）线级格式

Go（`pkg/overlay/crypto.go`，基于 `golang.org/x/crypto/chacha20poly1305`）与浏览器 Worker（`web-sdk/kcp-engine.js`，纯 JS 实现 SHA-256、ChaCha20、Poly1305 与常量时间校验）使用完全相同的规则：

- **密钥派生**：`key = SHA-256( min(a,b) 的大端 8 字节 || max(a,b) 的大端 8 字节 || UTF-8(networkSecret) )`，取 32 字节。默认 `networkSecret = "default-p2p-overlay-cluster-secret"`。
- **分组构造**：`Seal(src, dst, frame)` 输出 `cipher = frame[0:16] || AEAD_Seal(key, nonce, plaintext=frame[16:], aad)`，长度恒为 `len(frame)+16`。
  - `frame[0:16]` 是 KCP 帧最前面的 16 字节（含 conv、cmd、frg、wnd、ts 等）。把 KCP 帧头前 16 字节作为关联数据并留在明文位置，使中继可转发而无法伪造；`cmd`（PUSH/ACK）混入 Nonce，防止同连接内 ACK 与 PUSH 复用 Nonce。
- **Nonce（12 字节）**：`nonce[0:4] = BE32(uint32(src))`（源 NodeID 低 32 位）；`nonce[4:12] = frame[8:16]`，随后 `nonce[4] ^= frame[4]`（混入 KCP `cmd` 字节）。
- **AAD（32 字节）**：`BE64(src) || BE64(dst) || frame[0:16]`。源/目的交换或 KCP 头被篡改都会导致认证失败。
- 上述布局带来的 Nonce 唯一性依赖于 KCP 每帧 `ts`/`sn` 字段 + `cmd` 字节；`nonce` 与 `aad` 均使用发送方声称的 `src/dst`，接收方必须用包头里的 `SrcNodeID` 作为 `src`、自己的 NodeID 作为 `dst` 解密。
- **跨语言固定向量**（两端测试同时断言）：`src=aaaa000000000001`、`dst=bbbb000000000002`、默认 secret、`frame[i]=i*7+3 (len=40)` 时密文十六进制为
  `030a11181f262d343b424950575e656c604aa2bcad255392f9d6b8bf06ff42d504eb6a886c40cb65729fa67899c17920109cb9cccc4c036b`。
  Go 测试：`pkg/overlay/overlay_test.go` 的 `TestZeroRTTE2EEVectorInGo`；JS 测试：`web-sdk/test-kcp-node.js`。
- **注意**：`ZeroRTTE2EE` 在 JS 中按本地节点定向构造 `new ZeroRTTE2EE(selfNodeId, remoteNodeId, secret)`：`seal()` 用 `self→remote`，`open()` 用 `remote→self`。Go 的 `E2EESession` 则显式把 `src,dst` 传给 `Seal/Open`。

## 3. 带内信令（PacketType = 0x3 SIGNALING）

- `SignalingEnvelope` JSON 字段：`a`（action：`offer`/`answer`/`candidate`/`udp_probe`/`udp_probe_ack`）、`sdp`、`cand`、`udp`、`pub`、`sig`。
- `PackSignalingPacket` 先调用 `CompactSignalingSDP`：逐行去首尾空白，跳过 `a=rtpmap:` / `a=fmtp:` / `a=rtcp-fb:` / `a=extmap:` 音视频冗余行；若有内容，每行以 `\n` 结尾（含最后一行）。随后对紧凑 JSON 做 **raw Deflate**（无 zlib/gzip 头，`compress/flate` ↔ 浏览器 `CompressionStream("deflate-raw")`，Node 测试中与纯 JS 解压往返验证），在包头置 `FlagCompressed`。整个压缩后载荷必须 `<= 1180` 字节，否则返回 `ErrPacketTooLarge`。
- JS Worker 的 `sendInbandSignaling` 与 Go `PackSignalingPacket` 产生相同格式，因此 Browser ↔ Native 可直接互相解析对方发出的带内信令。
- Browser 侧信令流向：若节点有 SuperNode 中继链路（`defaultRelayPeerId`），Offer/Answer/ICE 候选封装为 SIGNALING 包经中继链路带内发送；若无中继链路但连接了 Lighthouse，则走 Lighthouse `signal` 消息冷启动；收到 Native 在带内回送的 Answer 后同样经中继带内继续 trickle，Lighthouse 掉线不影响打洞。

## 4. Lighthouse 引导服务器（`cmd/lighthouse`）

- 定位：只做发现、冷启动信令转发与轻量 STUN 反射；**绝不转发业务数据**，不是 TURN。
- WebSocket `GET /ws`（JSON 文本消息）：
  - 客户端→服务器：`{"type":"register","node_id":"<hex16>","role":"supernode|native|browser","udp_addr":"host:port"}`；`{"type":"heartbeat"}`（每 20 秒）；`{"type":"signal","target_id":"<hex16>","signal":{"action":"offer|answer|candidate","sdp":"...","candidate":"..."}}`（仅已注册节点；单条原始消息 `<= 8192` 字节）。
  - 服务器→客户端：
    - `{"type":"welcome","node_id":...,"public_ip":"<客户端出口 IP>","stun_udp":"<ip:port>","seeds":[SeedCandidate...]}`（注册后立即发送）。
    - `{"type":"seeds","public_ip":...,"stun_udp":...,"seeds":[...]}`（每次心跳回复，用于刷新对端列表）。
    - `{"type":"signal","from_id":"<发送者>","target_id":...,"signal":{...}}`（原样转发给在线目标）。
    - `{"type":"signal-error","target_id":...,"reason":"peer offline"}`（目标不在线时回给发送者）。
  - `SeedCandidate`：`node_id`、`role`、`public_ip`、`udp_addr`（`register` 里为 `0.0.0.0`/`::`/空主机时用连接源 IP 归一化替换）、`signaling_url`、`rtt_score_ms`、`last_seen`。种子排序：`supernode` 优先，再按 `node_id` 字典序，保证所有节点选到稳定的首个超级节点作 0-RTT 默认中继。
  - 活跃判定：15 秒清扫一次，超过 60 秒未收到心跳（`LastSeen`）的会话被关闭并删除。
- HTTP：`GET /api/seeds`（带 `Access-Control-Allow-Origin: *`）返回 `{public_ip, stun_udp, seeds, timestamp}`，可用 `?node_id=` 排除自身。静态站点 `/` 由 `-web` 指定目录提供。
- 轻量 UDP STUN（`-stun`，默认 `:3478`）：实现 RFC 5389 Binding Request（类型 `0x0001`、Magic Cookie `0x2112A442`）→ Binding Success Response（`0x0101`，含 12 字节事务 ID 与 `XOR-MAPPED-ADDRESS (0x0020)` 属性，IPv4，端口异或 `0x2112`、IP 异或 Cookie）。`welcome`/`seeds` 中的 `stun_udp` 为 Lighthouse 观测到的客户端 IP + STUN 监听端口。

## 5. Go Native Peer（`pkg/native`）

- `native.Listen(Config{LighthouseURL, UDPListenAddr, NetworkSecret, WorkerShards, IsSuperNode})` 启动：
  - 按 `SrcNodeID` 哈希分片的多协程 Worker Pool + 1200B `sync.Pool` 报文缓冲；
  - Raw UDP 监听循环（识别 STUN Binding Success 响应分流给 NAT 映射发现协程，其余送入 Worker）；
  - 10ms KCP 更新定时器（在锁外采样 `PeekLink()` 的 `bufferedAmount` 驱动背压，避免重入死锁）；
  - 若配置了 `LighthouseURL`，维护 WebSocket 长连接：断线 2 秒重连，注册时上报 `node_id`、`role`（`supernode` 或 `native`）与本地 `udp_addr`，另有独立 20 秒心跳协程。
- 种子与直连：
  - 收到 `welcome`/`seeds` 后记录 `public_ip`/`stun_udp`（首个 `stun_udp` 触发一次 STUN 映射发现），对每个带 `udp_addr` 的种子调用 `AddDirectUDPLink`；首个 `supernode` 通过 `SetDefaultUDPRelay` 成为 0-RTT 默认中继。
  - `advertisedUDPAddr()` 优先返回 STUN 发现的反射地址，否则 `public_ip:本地UDP端口`。
  - `Connect(remoteID)` 是 0-RTT 的：立即返回 `Conn`；若已从种子得知目标 UDP 地址则立即安装直连；`Write` 时若既无直连也无默认中继会明确返回错误。
  - 首次经中继发包会触发 `initiateBackgroundHolePunch`，发送 `udp_probe`（携带自身 advertised UDP 地址）；对端收到后安装直连并回 `udp_probe_ack`（携带自身地址），双方获得直连 UDP 链路后路由表原子升级。
- `Conn`：`Write` 将大于 `MSS*32` 的写入切块送入 KCP；KCP 输出回调中只做 E2EE 封装 + 路由发送，不再调用任何 KCP 方法（修复旧版重入 `SetBackpressure` 死锁）。`Read`/`Write` 尊重 `SetDeadline`/`SetReadDeadline`/`SetWriteDeadline`（超时返回 `os.ErrDeadlineExceeded`）。
- **WebRTC 应答端（`pkg/native/webrtc.go`，Pion v4）**：
  - 收到 Lighthouse 转发的 `signal{action:"offer",sdp}`（或带内 SIGNALING 的 `offer`）时创建 `*webrtc.PeerConnection`（开启 `SetIncludeLoopbackCandidate(true)` 以支持本机/CI 直连），注册 `OnDataChannel`：数据通道包装为 `rtcTransportLink` 注册进 Router，收到的原始包送入 `IngestRawPacket`。
  - 先注册 `OnDataChannel` 再 `SetRemoteDescription(offer)`、`CreateAnswer`、`SetLocalDescription`，通过 `webrtc.GatheringCompletePromise` 等待 ICE 收集（最多 3 秒）后以 **single non-trickle answer** 返回完整 SDP；同时支持 trickle `candidate` 消息（Offer 前到达的候选缓存在 `pendingCands`，设置远端描述前到达的缓存在 `peerState.candidates`）。
  - 经 Lighthouse 收到的 Offer，其 Answer 通过 Lighthouse `signal` 发回；经中继带内收到的 Offer，其 Answer 经 `sendInbandSignaling` 以压缩 SIGNALING 包沿中继返回（Lighthouse 离线也可完成打洞）。
- 对外适配器：`AttachWebRTCDataChannel(remoteID, dc)` 可绑定任意满足 `Send/BufferedAmount/Close` 的数据通道（如 Pion DataChannel）。

## 6. 浏览器 SDK（`web-sdk/`）

- `kcp-engine.js`：`PacketType/HeaderFlags/BackpressureMode`、20B 头编解码、`KCPConnection`（Sans-IO KCP + 三级背压 + 10ms/事件混合驱动）、`compactSignalingSDP`、纯 JS `sha256`、`chacha20Poly1305Seal/Open`、`ZeroRTTE2EE`、`deflateRaw/inflateRaw`。
- `p2p-worker.js`（独立 Web Worker）：
  - `init`（`nodeId` + 可选 `networkSecret`）、`ensure-session`、`attach-datachannel`（优先 Transferable 移交 `RTCDataChannel`，不支持时回退为 `ArrayBuffer` 零拷贝代理 `raw-rx`/`raw-tx`）、`kcp-send`、`send-inband-signal`；
  - 入站：`KCP_DATA` 解密并 `input`→`recv` 交付主线程；`SIGNALING` 在 `FlagCompressed` 时先 `inflateRaw`，解析 Go 短键 `a/sdp/cand/udp` 归一化为 `{action,sdp,candidate,udp}` 后发给主线程；`PING_PONG` 回 `PONG`；叶子节点不转发非本机包。
  - 发送：优先直达链路，否则 `defaultRelayPeerId`（0-RTT 中继）并在首次发包时 `request-hole-punch`；`bufferedAmount > 64KB` 熔断、`<=64KB` 温和模式、`0` 极速模式；`onbufferedamountlow` 恢复并 `flush`。
- `p2p-client.js`：`BrowserOverlayPeer`：
  - `connect(id)` 立即返回 `VirtualP2PConnection`（`send`、`onMessage(evt{data,text,relayed})`、`onStateChange` 获取 `pathMode`/`backpressurePaused`）；
  - 冷启动：连接 Lighthouse，`onopen` 发送 `register`（`role:"browser"`）并每 20 秒 `heartbeat`；断线 2 秒重连；`welcome` 里若有 `stun_udp` 则改用 `stun:<host:port>` 作为 ICE 服务器；若首个种子 `role==="supernode"`，主动向其发起 WebRTC 连接并作为中继链路（`asRelayLink=true`）挂载，使 Worker 立即拥有 0-RTT 中继出口。
  - 后台打洞：有中继链路时通过 Worker 带内发送压缩 Offer/Answer/ICE；否则有 Lighthouse 时走 `signal` 冷启动；Answer/候选到达顺序不做假设——未设置远端描述前候选暂存，设置后批量补加；Answer 沿与 Offer 相同的通道回送。
  - 收到 Worker `signal-error`（带内无中继可用）时回退 Lighthouse 冷启动。

## 7. Go Wasm 核心（`cmd/wasm-core`）

`GOOS=js GOARCH=wasm` 编译后挂载全局 `OverlayWasm`，函数统一以 `syscall/js` 支持的类型返回（`Uint8Array` 用 `Uint8Array`/`ArrayBuffer` 输入）；失败时返回 `null` 并把错误文本写入全局 `OverlayWasmLastError`。导出函数：`generateNodeID`、`deriveNodeID`、`encodeHeader`、`decodeHeader`、`decrementTTLInPlace`、`seal`、`open`、`packSignaling`、`compressSignaling`、`decompressSignaling`、`hexEncode`。启动时还设置 `OverlayWasmNodeID`。

## 8. 自动化验证（GitHub Actions）

`ci-release.yml` 在每次 push/PR 上执行：
- Go：`go vet ./pkg/... ./cmd/...`；`go test -v -race -coverprofile=coverage.txt ./pkg/overlay/...`。除协议栈单元测试外，`pkg/overlay` 的外部测试包还覆盖：
  - `native_integration_test.go`：两个真实 `native.Listener` 经 Raw UDP 建立 KCP+E2EE 连接，40KB 多分片双向传输、回显、读超时；无路由时 `Write` 快速失败；
  - `native_webrtc_test.go`：假 Lighthouse WebSocket 服务器 + Pion 客户端 Offer → Native Pion Answer → DataChannel 打开 → 发送 `PING_PONG` 收到 `PONG`。
- JS：`node --check` 三个脚本 + `node web-sdk/test-kcp-node.js`（20B 头/MTU、三级背压、KCP 分片抗 10% 丢包、E2EE 跨语言向量与篡改拒绝、raw Deflate、SDP 压缩）。
- 构建矩阵：`linux/darwin`（amd64、arm64）与 `windows/amd64` 交叉编译 `lighthouse`、`native-peer`；`GOOS=js GOARCH=wasm go build ./cmd/wasm-core` 并打包 `web-sdk/`；打 `v*` tag 时生成并发布 `p2p-overlay-net-release.zip`。
- `pages.yml`：push 到 `main` 时把 `web-sdk/` 部署到 GitHub Pages 作为浏览器测试面板。