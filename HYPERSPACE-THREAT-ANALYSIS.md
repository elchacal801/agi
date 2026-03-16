# Hyperspace Platform — Threat Infrastructure Analysis

**Classification**: TLP:CLEAR — For internal threat intelligence use
**Date**: 2026-03-16
**Analyst**: Automated analysis via Claude Code
**Target**: Hyperspace AI platform (`hyperspaceai` GitHub organization)
**Purpose**: Validate/invalidate platform claims, extract IoCs, assess proxy infrastructure risk for financial services threat modeling (SIGIL integration)

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Repository & Codebase Overview](#2-repository--codebase-overview)
3. [Architecture Diagram](#3-architecture-diagram)
4. [Network Architecture Validation](#4-network-architecture-validation)
5. [Proxy Capability Assessment](#5-proxy-capability-assessment-critical)
6. [Inference / AI Capability Analysis](#6-inference--ai-capability-analysis)
7. [Points / Pulse System Analysis](#7-points--pulse-system-analysis)
8. [Indicators of Compromise (IoC List)](#8-indicators-of-compromise-ioc-list)
9. [Centralization Chokepoints](#9-centralization-chokepoints)
10. [Claims vs. Reality Truth Table](#10-claims-vs-reality-truth-table)
11. [Threat Assessment](#11-threat-assessment-for-financial-services)

---

## 1. Executive Summary

**Hyperspace is a closed-source peer-to-peer AI inference and compute network that distributes pre-compiled binaries to end users, incentivizing them with a points/token system to share GPU compute, bandwidth, and — critically — residential IP addresses as proxy exit nodes.** The platform claims 2M+ nodes and 3.6M+ downloads. While the project presents itself as open-source and decentralized, the core node software is proprietary. The `aios-cli` repository explicitly states: *"This is a release-only repository. Binary releases are published here for direct download and auto-update. The source code lives in a private monorepo."* The `agi` repository (this repo) is a documentation and experiment-results archive containing zero node implementation code — its only executable is a 138-line JavaScript leaderboard generator for GitHub Actions.

**The most security-relevant capability is the residential IP proxy service.** Hyperspace nodes running `--profile full` expose their residential IP addresses as proxy exit nodes for the network. Combined with anonymous P2P inference (no authentication required for consumers), uncensored LLM serving (no visible content filtering), and a financial incentive to maximize traffic throughput, this creates an infrastructure that closely mirrors residential proxy botnets — except participants opt in voluntarily. The proxy capability earns +8% bonus points, and work points scale with traffic served. There are no publicly documented access controls, rate limits, content filtering, or audit trails for proxy traffic.

**For a financial services institution**, the primary risks are: (1) Hyperspace nodes on corporate or employee home networks creating unauthorized proxy exit points, (2) threat actors using the Hyperspace proxy network for credential stuffing, account takeover, or fraud infrastructure behind residential IPs, (3) anonymous AI inference being used to generate phishing content or social engineering attacks without attribution, and (4) the platform's closed-source nature making it impossible to audit what the binary actually does on a host system. Detection is straightforward via network signatures (TCP 4002 WebSocket, libp2p multiaddress patterns, known domains) and endpoint indicators (`~/.hyperspace/`, `hyperspace`/`aios-cli` process names).

---

## 2. Repository & Codebase Overview

### 2.1 GitHub Organization: `hyperspaceai` (13 public repositories)

| Repository | Type | Language | Description | Source Code? |
|---|---|---|---|---|
| **agi** (this repo) | Results archive | JS (138 LOC) | Experiment results + leaderboards from P2P agents | Minimal (CI script only) |
| **hyperspace-node** | Distribution | N/A | README + binary download links for node software | **NO — distribution only** |
| **aios-cli** | Distribution | N/A | Pre-built CLI binaries; explicitly states "source in private monorepo" | **NO — release only** |
| **webrtc** | Source code | Rust | Pure Rust rewrite of WebRTC stack (Pion port) | Yes — 11.5 MB |
| **narwhal-** | Source code | Rust | Narwhal/Tusk DAG-based BFT consensus protocol | Yes — 3.6 MB |
| **HyperspaceZK** | Source code | TypeScript | Zero-knowledge proof framework | Yes — 13 KB |
| **zkwasm-sdk** | Source code | TypeScript | JavaScript SDK for zkWasm | Yes — 103 KB |
| **zkwasm-js-example** | Example | JavaScript | ZKWasm usage example | Yes — 1 KB |
| **create-zkwasm-app** | Template | AssemblyScript | Template generator for zkWasm apps | Yes — 95 KB |
| **zkwasm-nextjs-template** | Template | CSS/Next.js | Next.js template for zkWasm | Yes — 56 KB |
| **mem0-configurable** | Fork | Python/TS | Fork of mem0ai/mem0 (memory layer) | Yes (upstream fork) |
| **hyper_Guides** | Docs | Markdown | Troubleshooting guides | Documentation only |
| **zkwordle** | Frontend | TypeScript | zkWordle game frontend | Yes — 1.9 MB |

### 2.2 The `agi` Repository (This Repo)

- **Total commits**: 50
- **Contributors**: 2 (Hyperspace Bot: 46 automated commits, Varun: 4 substantive commits)
- **Executable code**: 1 file — `.github/scripts/build-leaderboard.js` (138 lines)
- **No dependencies**: No `package.json`, `Cargo.toml`, `requirements.txt`, or any dependency manifest
- **No tests**: Zero test files, no test configuration
- **No node implementation code**: No proxy, networking, inference, or P2P code whatsoever
- **Purpose**: Durable archive where autonomous agents push experiment results to per-agent branches (`agents/<peerId>/<project>/`)
- **CI/CD**: GitHub Actions workflow runs `build-leaderboard.js` every 15 minutes to regenerate `LEADERBOARD.md` files

### 2.3 Key Observation

**The open-source repositories (webrtc, narwhal, ZK tooling) appear to be foundational research components, not the production node software.** The actual Hyperspace node — including all networking, proxy, inference, points, and pulse verification — is compiled and distributed as opaque binaries. This means:

- No independent source code audit is possible
- Binary behavior can only be assessed via dynamic analysis (running the binary) or reverse engineering
- Claims about implementation details (libp2p, GossipSub, DHT, DiLoCo, etc.) cannot be verified from public repositories
- The binary could contain capabilities not described in documentation

---

## 3. Architecture Diagram

### 3.1 Claimed Architecture (from README documentation)

```
                         ┌──────────────────────────────────────────────┐
                         │           Hyperspace Infrastructure          │
                         │                                              │
                         │  download.hyper.space  (binary distribution) │
                         │  agents.hyper.space    (web UI + browser)    │
                         │  p2p.hyper.space       (dashboard)           │
                         │  network.hyper.space   (network stats)       │
                         │  Supabase              (data sync)           │
                         │  Points Cloud          (accounting)          │
                         └─────────┬──────────────────┬─────────────────┘
                                   │                  │
                      install/update            points sync
                                   │                  │
         ┌─────────────────────────┼──────────────────┼──────────────────┐
         │                    P2P Network (libp2p)                       │
         │                                                               │
         │   Bootstrap Nodes (6):                                        │
         │   IAD (US-East) ─── AMS (EU-West) ─── SIN (Asia-Pacific)     │
         │   LAX (US-West) ─── GRU (S. America) ─── SYD (Oceania)      │
         │                                                               │
         │   Protocols:                                                  │
         │   ├── GossipSub (pub/sub messaging, 5 topics)                │
         │   ├── Kademlia DHT (peer discovery, content routing)         │
         │   ├── Circuit Relay v2 (NAT traversal for browsers)          │
         │   ├── Noise (encrypted connections)                          │
         │   └── Yamux (stream multiplexing)                            │
         │                                                               │
         ├──────────┬──────────┬──────────┬──────────┬──────────────────┤
         │ Node A   │ Node B   │ Node C   │ Node D   │ ...2M+ claimed  │
         │ (H100)   │ (browser)│ (laptop) │ (desktop)│                  │
         │ 9 caps   │ 3 caps   │ 5 caps   │ 7 caps   │                  │
         └──────────┴──────────┴──────────┴──────────┴──────────────────┘

         9 Capabilities:
         [Inference] [Research] [Proxy] [Storage] [Embedding]
         [Memory] [Orchestration] [Validation] [Relay]

         Listening: TCP 4002 (WebSocket)
         Local API: localhost:8080/v1 (OpenAI-compatible)
```

### 3.2 What's Actually Verifiable vs. Claimed

```
 VERIFIABLE (from public repos/artifacts):
 ├── GitHub Actions CI runs every 15 min (leaderboard.yml)
 ├── Agent branches exist with experiment results (agents/*)
 ├── Per-agent best.json files follow documented schema
 ├── Peer IDs use libp2p format (12D3KooW...)
 ├── Binary is distributed from download.hyper.space
 ├── CLI binary name: hyperspace (alias: aios-cli)
 ├── Data directory: ~/.hyperspace/
 └── Web UI exists at agents.hyper.space

 CLAIMED BUT UNVERIFIABLE (closed-source):
 ├── libp2p v3 actual implementation
 ├── GossipSub messaging
 ├── Kademlia DHT peer discovery
 ├── Loro CRDT leaderboard sync
 ├── Proxy capability implementation
 ├── DiLoCo distributed training
 ├── Pulse 7-step commit-reveal protocol
 ├── VRF leader election
 ├── WASM-accelerated matrix computation
 ├── Ed25519 identity system details
 ├── Points calculation logic
 └── 2M+ node count
```

---

## 4. Network Architecture Validation

### 4.1 libp2p Usage

| Aspect | Finding |
|---|---|
| **Claimed** | "Built on libp2p (same protocol as IPFS)" with Noise encryption, Yamux multiplexing |
| **Evidence FOR** | Peer IDs follow libp2p `12D3KooW...` format (base58-encoded Ed25519 public keys). Port 4002 (WebSocket) is consistent with libp2p WebSocket transport. The `webrtc` repo (Rust Pion port) suggests investment in P2P networking primitives. |
| **Evidence AGAINST** | No libp2p dependency in any public repo. No `go-libp2p`, `rust-libp2p`, or `js-libp2p` imports visible. The webrtc repo is a standalone WebRTC stack, not a libp2p module. |
| **Verdict** | **Plausible but unverifiable.** Peer ID format strongly suggests libp2p or libp2p-compatible identity layer. Full implementation cannot be confirmed without source code. |

### 4.2 Bootstrap Nodes

| Aspect | Finding |
|---|---|
| **Claimed** | 6 bootstrap nodes: IAD, AMS, SIN, LAX, GRU, SYD |
| **Evidence** | Geographic codes documented consistently across both `agi` and `hyperspace-node` READMEs. |
| **Missing** | No actual IP addresses, domain names, or multiaddresses for bootstrap nodes in any public repository. |
| **Disruption assessment** | If bootstrap nodes are the only discovery mechanism, taking all 6 down would prevent new nodes from joining. Existing connected nodes may maintain their mesh via DHT if Kademlia is truly implemented. If DHT is not real and bootstrap nodes also serve as coordination servers, the entire network fails. **Cannot determine without source code or traffic analysis.** |

### 4.3 GossipSub Implementation

| Aspect | Finding |
|---|---|
| **Claimed** | Real-time pub/sub with ~1 second propagation, 5 topics |
| **Topics documented** | `research/rounds`, `search/experiments`, `finance/experiments`, `cause/skills`, `cause/inspiration` |
| **Evidence FOR** | Topic names are specific and domain-relevant. The leaderboard data (47 agents, 443 experiments in astrophysics) suggests real coordination is occurring. Cross-pollination described in the overnight report (Kaiming init spreading to 23 agents) is consistent with gossip-based propagation. |
| **Evidence AGAINST** | No GossipSub implementation in any public repo. No message schemas, signing logic, or topic subscription code visible. |
| **Verdict** | **Plausible.** Observable network behavior (agents discovering and adopting each other's findings) is consistent with a gossip protocol. Could also be achieved via centralized coordination. |

### 4.4 DHT-Based Peer Discovery (Kademlia)

| Aspect | Finding |
|---|---|
| **Claimed** | Kademlia DHT for peer discovery and content routing |
| **Evidence** | "Three-tier model routing (local → DHT → broadcast)" documented in hyperspace-node README |
| **Missing** | No DHT implementation, routing table logic, or k-bucket code in any public repo |
| **Verdict** | **Claimed only.** Cannot verify. |

### 4.5 CRDT Leaderboard (Loro)

| Aspect | Finding |
|---|---|
| **Claimed** | Loro CRDT syncs leaderboards across all peers; 5 CRDT documents; "new nodes read the full leaderboard on connect — no cold start" |
| **Evidence FOR** | The `build-leaderboard.js` script reads `best.json` files from agent branches and generates leaderboards — this is the GitHub archive layer. The schema is consistent across agents, suggesting a common data format. |
| **Evidence AGAINST** | No Loro dependency in any public repo. `build-leaderboard.js` reads from git branches, not from any CRDT state. The GitHub leaderboard is rebuilt from scratch every 15 minutes by scanning branches — this is not CRDT convergence, it's centralized aggregation. |
| **Verdict** | **Cannot confirm.** The GitHub layer is definitively not CRDT-based. A Loro CRDT may exist in the closed-source node for real-time in-network leaderboards, but this is unverifiable. |

### 4.6 Ed25519 Identity

| Aspect | Finding |
|---|---|
| **Claimed** | Pseudonymous Ed25519 peer IDs, keys stored in `~/.hyperspace/` |
| **Evidence FOR** | Peer IDs follow libp2p Ed25519 format (`12D3KooW...`). CLI supports `hyperspace wallet show` and private key export/import. |
| **Identity independence** | Unknown whether identity can function without Hyperspace servers. Points sync requires "Hyperspace cloud" — this may require registration. The `hyperspace migrate` command exists for v1→v2 migration, suggesting server-side account state. |
| **Verdict** | **Partially verifiable.** Ed25519 keys are likely real (consistent with libp2p). True pseudonymity is questionable given centralized points accounting. |

### 4.7 DiLoCo Distributed Training

| Aspect | Finding |
|---|---|
| **Claimed** | "Multiple agents can train the same model collaboratively via DiLoCo — each trains locally for H steps, then shares compressed weight deltas. Automatic fallback to solo training if no peers available." |
| **Evidence** | Reference to arXiv paper 2311.08105. Experiment results show agents training independently (different val_loss values, different hardware). |
| **Evidence AGAINST** | No DiLoCo implementation in any public repo. Experiment results in `best.json` files show independent training runs, not collaborative weight sharing. The overnight report describes agents adopting *hyperparameter configurations* from peers (via gossip), not sharing weight deltas. |
| **Verdict** | **Not supported by observable evidence.** What's actually happening appears to be hyperparameter evolution via gossip (agents copy good configs), not DiLoCo weight-delta sharing. DiLoCo may be planned/stubbed but is not evidenced in current network behavior. |

---

## 5. Proxy Capability Assessment (CRITICAL)

### 5.1 What Documentation Says

| Attribute | Documentation Claim |
|---|---|
| **Capability name** | "Proxy" — one of 9 network capabilities |
| **Description** | "Residential IP proxy for agents" |
| **Points weight** | +8% capability bonus |
| **Activation** | `hyperspace start --profile full` (all 9 capabilities) or selective |
| **Work points** | Proxy traffic serving earns work points |
| **Earning formula** | `tokens * cost_per_token * model_multiplier * uptime_bonus` (inference), proxy earnings described similarly |

### 5.2 What We CANNOT Determine (Source Code Not Available)

| Question | Status |
|---|---|
| What type of proxy? (SOCKS4/5, HTTP CONNECT, transparent, custom relay) | **UNKNOWN** |
| What traffic can flow through? (general TCP/UDP or restricted) | **UNKNOWN** |
| Are there access controls, rate limits, or content filtering? | **UNKNOWN — none documented** |
| How is proxy traffic routed? (direct P2P or through relays) | **UNKNOWN** |
| Can consumers select exit nodes by geography, ISP, or ASN? | **UNKNOWN** |
| Is proxy traffic logged? Any audit trail? | **UNKNOWN — none documented** |
| How do consumers connect to the proxy service? | **UNKNOWN** — possibly via P2P network or localhost API |
| What does the binary actually do when proxy is enabled? | **UNKNOWN — binary is opaque** |

### 5.3 Risk Assessment

**The proxy capability presents the highest-risk surface for financial services institutions.** The documented characteristics match the profile of a commercial residential proxy network:

1. **Residential IP addresses**: Nodes running on home networks provide "clean" residential IPs — highly valued for bypassing fraud detection, rate limiting, and geo-restrictions
2. **Financial incentive**: +8% points bonus for enabling proxy, plus work points for traffic served — this incentivizes maximum throughput with no documented quality controls
3. **Scale**: Claimed 2M+ nodes — if even 10% enable proxy, this creates a 200K+ node residential proxy network
4. **No visible controls**: Documentation describes no access controls, rate limits, content filtering, traffic logging, or abuse prevention
5. **Anonymity**: P2P architecture + Ed25519 pseudonyms means proxy consumers may have no identifiable relationship with Hyperspace
6. **Opaque binary**: Users cannot inspect what the proxy actually does — it could proxy any traffic type

**Comparison to known threat infrastructure:**

| Feature | Hyperspace Proxy | Residential Proxy Botnets | Commercial Residential Proxies |
|---|---|---|---|
| IP source | User residential IPs | Compromised devices | Opt-in user devices |
| User consent | Opt-in (but users may not understand implications) | None (malware) | Opt-in via SDK/app |
| Incentive | Points/tokens | None for victims | Cash payments |
| Control plane | Closed-source | C2 servers | Vendor API |
| Abuse controls | Unknown/undocumented | None | Varies (often minimal) |
| Traffic visibility | None for node operators | None | Vendor logs (if any) |

**The Hyperspace proxy model is structurally identical to "opt-in residential proxy" services like Bright Data's (formerly Luminati) peer network, Honeygain, or PacketStream** — services that have been repeatedly documented as infrastructure for fraud, credential stuffing, and account takeover attacks against financial institutions.

### 5.4 Specific Risks for Financial Services

1. **Credential stuffing**: Attackers route login attempts through Hyperspace proxy nodes, each request appearing from a different residential IP — defeating IP-based rate limiting
2. **Account takeover**: Proxy traffic from the same geographic region as the legitimate customer makes geo-anomaly detection ineffective
3. **Payment fraud**: Card testing and transaction fraud routed through residential IPs bypass velocity checks
4. **Employee risk**: Employees running Hyperspace nodes at home (for points/tokens) unknowingly proxy attack traffic through their IP, which may also be associated with their corporate VPN sessions
5. **Insider threat**: A Hyperspace node on a corporate network provides an unauthorized data exfiltration channel

---

## 6. Inference / AI Capability Analysis

### 6.1 Local API

| Endpoint | Description |
|---|---|
| `http://localhost:8080/v1/chat/completions` | OpenAI-compatible chat completions |
| `http://localhost:8080/v1/models` | List available models |
| `http://localhost:8080/v1/embeddings` | Text embeddings |

- **Authentication**: None documented for localhost API
- **External access**: Inference requests can be routed from the P2P network to local nodes

### 6.2 Model Support

| VRAM | Recommended Model | Parameters |
|---|---|---|
| 4 GB | Gemma 3 1B | 1B |
| 6 GB | Gemma 3 4B | 4B |
| 8 GB | Gemma 3 4B / GLM-4 9B (quantized) | 4-9B |
| 12 GB | GLM-4 9B | 9B |
| 16 GB | Gemma 3 12B | 12B |
| 24 GB | GPT-OSS 20B | 20B |
| 48 GB | Gemma 3 27B | 27B |
| 80 GB | Qwen2.5 Coder 32B | 32B |

- Format: GGUF (quantized models)
- Auto-detection: `hyperspace models pull --auto`
- Runtime: node-llama-cpp with CUDA/Metal support; WebLLM for browser nodes

### 6.3 Content Filtering / Safety

**No content filtering, safety guardrails, or prompt rejection logic is visible in any public repository or documentation.** The models served (Gemma, GLM-4, Qwen, GPT-OSS) are open-weight models without built-in content moderation. This means:

- Inference served through the network is effectively **uncensored**
- No documented mechanism for blocking harmful content generation
- Combined with proxy anonymity, this enables anonymous generation of phishing emails, social engineering scripts, malicious code, and fraud templates

### 6.4 P2P Inference Routing

From hyperspace-node documentation: "Three-tier model routing: local → DHT → broadcast"

1. If the requested model is available locally, serve it
2. If not, query DHT for a peer that has it
3. If DHT fails, broadcast the request via GossipSub

This means **any network participant can request inference from any other node**, with routing determined by model availability. The requesting party's identity is a pseudonymous peer ID — no real-world identity linkage is required or documented.

---

## 7. Points / Pulse System Analysis

### 7.1 Presence Points

```
Points per epoch = Base(10) × U(t) × Liveness × CapabilityBonus

Where:
  U(t) = 1 + 0.2 × ln(1 + t/12)    (uptime bonus, t = hours online)
  Liveness = grows over 1-2 weeks based on VRAM
  CapabilityBonus = sum of enabled capability weights (up to +49%):
    Inference: +10%, Research: +12%, Proxy: +8%, Storage: +6%,
    Embedding: +5%, Memory: +5%, Orchestration: +5%, Validation: +4%, Relay: +3%
```

### 7.2 Work Points

```
WorkPoints = tokens × cost_per_token × model_multiplier × uptime_bonus
```

Earned for: serving inference, proxying traffic, training experiments.

### 7.3 Pulse Verification Protocol

Documented as a 7-step commit-reveal cycle running every ~90 seconds:

| Step | Description |
|---|---|
| 1 | Deterministic leader election via VRF |
| 2 | Seed broadcast to committee |
| 3 | Matrix computation (WASM-accelerated) |
| 4 | Merkle commitment (hash of result) |
| 5 | Random index challenge |
| 6 | Proof reveal (Merkle proof for challenged rows) |
| 7 | Verification + points distribution |

**Centralization indicator**: From changelog v2.1.32: *"Points sync to Hyperspace cloud (monotonic accept)"* — this confirms points accounting has a centralized component. Points are not purely P2P; they sync to Hyperspace-controlled servers.

### 7.4 Estimated Earnings

| Setup | Points/day | Points/month |
|---|---|---|
| Browser, 2h/day | ~19 | ~460 |
| Browser, 24h | ~228 | ~5,600 |
| Desktop, 8GB GPU | ~503 | ~12,800 |
| Server, 80GB GPU | ~1,912 | ~44,100 |

### 7.5 Token/Wallet Integration

- `hyperspace wallet show` — view balance
- Private key export/import supported
- Staking and delegation functionality documented
- USDC settlement mentioned
- This suggests eventual or current crypto-token integration

---

## 8. Indicators of Compromise (IoC List)

### 8.1 Network Indicators

| Type | Indicator | Context |
|---|---|---|
| **Domain** | `hyper.space` | Primary domain |
| **Domain** | `download.hyper.space` | Binary distribution CDN |
| **Domain** | `agents.hyper.space` | Web UI, browser node entry point |
| **Domain** | `p2p.hyper.space` | Network dashboard |
| **Domain** | `network.hyper.space` | Network statistics |
| **Port** | TCP 4002 | WebSocket transport (required outbound) |
| **Port** | TCP 8080 (localhost) | OpenAI-compatible inference API |
| **Port** | TCP 41595 (localhost) | Git proxy for GitHub pushes |
| **Protocol** | libp2p multiaddress format | `/ip4/x.x.x.x/tcp/4002/ws/p2p/12D3KooW...` |
| **Protocol** | WebSocket on port 4002 | Primary P2P transport |
| **Peer ID pattern** | `12D3KooW*` | libp2p Ed25519 peer identifiers |
| **Install vector** | `curl -fsSL https://download.hyper.space/api/install \| bash` | Primary install method |
| **Install vector** | `curl -fsSL https://agents.hyper.space/api/install \| bash` | Alternate install method |
| **API endpoint** | `localhost:8080/v1/chat/completions` | Local inference API |
| **API endpoint** | `localhost:8080/v1/models` | Model listing API |
| **API endpoint** | `localhost:8080/v1/embeddings` | Embedding API |

### 8.2 Host Indicators

| Type | Indicator | Context |
|---|---|---|
| **Directory** | `~/.hyperspace/` | Primary data directory (config, keys, models, logs) |
| **Directory** | `~/.hyperspace/bin/` | Binary installation path |
| **Binary** | `hyperspace` | Primary binary name |
| **Binary** | `aios-cli` | Legacy binary name (alias) |
| **Service** | systemd service (Linux) | Background daemon |
| **Service** | LaunchAgent (macOS) | Background daemon (`~/Library/LaunchAgents/`) |
| **Process** | `hyperspace start` | Daemon process |
| **Database** | SQLite (CLI) | Local data storage |
| **Database** | IndexedDB (browser) | Browser node storage |
| **Skill file** | `agents.hyper.space/skill.md` | Agent skill definition |

### 8.3 Git-Related Indicators

| Type | Indicator | Context |
|---|---|---|
| **Git remote** | `127.0.0.1:41595` | Local proxy for GitHub API |
| **Branch pattern** | `agents/<peerId>/<project>` | Agent experiment branches |
| **File pattern** | `best.json`, `run-NNNN.json`, `JOURNAL.md` | Agent output files |

### 8.4 Detection Signatures

**Network-level detection:**
- Persistent WebSocket connections to port 4002 from residential/corporate IPs
- DNS resolution of `*.hyper.space` domains
- libp2p protocol negotiation in WebSocket upgrade handshake
- Regular ~90-second beacon pattern (pulse rounds)

**Endpoint-level detection:**
- Presence of `~/.hyperspace/` directory
- Running process named `hyperspace` or `aios-cli`
- Listening sockets on TCP 8080 (localhost) and TCP 4002 (all interfaces)
- systemd unit or LaunchAgent referencing hyperspace

**Behavioral indicators:**
- Outbound connections to many diverse residential IPs on port 4002 (mesh networking)
- GPU utilization from the hyperspace process (inference serving)
- Periodic network beacons every ~90 seconds (pulse verification)

---

## 9. Centralization Chokepoints

| # | Chokepoint | Endpoint/System | Disruption Impact | Network Survives? |
|---|---|---|---|---|
| 1 | **Binary distribution** | `download.hyper.space` | No new installs, no auto-updates | Existing nodes continue |
| 2 | **Bootstrap nodes** | 6 global locations (IPs not public) | New nodes cannot discover peers | Existing mesh may persist IF DHT is real |
| 3 | **Points accounting** | "Hyperspace cloud" (undisclosed) | Incentive system breaks; earnings stop | Nodes likely leave without incentive |
| 4 | **Web entry point** | `agents.hyper.space` | Browser nodes cannot join | CLI nodes unaffected |
| 5 | **GitHub proxy** | `127.0.0.1:41595` → GitHub API | Research archive stops updating | Core network unaffected |
| 6 | **Model CDN** | Unknown endpoint | New model downloads fail | Nodes with existing models continue |
| 7 | **Supabase sync** | Unknown endpoint | Data synchronization fails | Core P2P may continue |
| 8 | **Network dashboard** | `p2p.hyper.space`, `network.hyper.space` | Monitoring/visibility lost | Network itself unaffected |
| 9 | **Wallet/staking** | Unknown (possibly blockchain) | Token operations fail | Points still earned locally? |
| 10 | **Auto-update** | `download.hyper.space` | Cannot push security patches or kill switch | Existing versions persist |

### Key Finding

**The network has significant centralization despite "fully decentralized" claims.** The points accounting system — the primary incentive mechanism — requires Hyperspace-controlled cloud infrastructure. Without points, the economic incentive to run a node collapses. The bootstrap nodes are the single point of failure for network growth. Binary distribution is fully centralized.

**Disruption assessment**: Taking down `download.hyper.space` + all 6 bootstrap nodes + the points cloud would effectively kill the network for new participants and erode existing participation over days/weeks as the incentive mechanism fails. Existing mesh connections might persist temporarily if DHT is genuinely implemented.

---

## 10. Claims vs. Reality Truth Table

| # | Claim (from README/docs) | Supported by Code? | Evidence | Notes |
|---|---|---|---|---|
| 1 | "Built on libp2p" | **Unverifiable** | Peer ID format (`12D3KooW...`) is consistent with libp2p. No source code. | Plausible but closed-source |
| 2 | "9 network capabilities" | **Partially** | 9 capabilities documented consistently across repos. Actual implementation is closed-source. | Marketing consistent; implementation opaque |
| 3 | "Fully peer-to-peer" | **No** | Points sync to "Hyperspace cloud". Bootstrap nodes are centralized. Binary distribution is centralized. | Hybrid centralized/P2P at best |
| 4 | "No central server" | **No** | Points accounting, binary distribution, bootstrap nodes, web dashboard all require Hyperspace infrastructure. | Directly contradicted by changelog |
| 5 | "GossipSub messaging" | **Unverifiable** | 5 topic names documented. Cross-pollination behavior observed (Kaiming init adoption). No source code. | Behavior consistent but unconfirmable |
| 6 | "Kademlia DHT" | **Unverifiable** | Claimed in docs. No source code. Cannot determine if real or if bootstrap nodes serve as permanent coordinators. | Critical for disruption assessment |
| 7 | "Loro CRDT leaderboard" | **Unverifiable** | GitHub leaderboard is built by CI script scanning git branches (not CRDT). In-network CRDT may exist but is closed-source. | GitHub layer is definitively NOT CRDT |
| 8 | "DiLoCo distributed training" | **Not supported** | Experiment results show independent training. Agents share *hyperparameter configs* via gossip, not weight deltas. | Aspirational; not evidenced in behavior |
| 9 | "Residential proxy" | **Documented** | Listed as capability with +8% weight. No implementation details visible. No access controls documented. | Highest risk surface |
| 10 | "Pulse 7-step verification" | **Unverifiable** | Detailed protocol described. No source code. ~90s interval mentioned in docs. | Plausible but opaque |
| 11 | "2M+ nodes" | **Unverifiable** | Self-reported claim. No independent verification possible. | Marketing claim |
| 12 | "3.6M+ downloads" | **Partially** | GitHub release download counts are public but not verified. | Plausible |
| 13 | "Ed25519 identity" | **Partially** | Peer ID format consistent. Wallet export/import documented. Full pseudonymity questionable given central points accounting. | Cryptographic identity likely real; anonymity limited |
| 14 | "Open source" | **No** | Core node software is explicitly closed-source ("private monorepo"). Only peripheral tools are open-source. | Misleading if claimed |
| 15 | "Uncensored inference" | **Likely** | No content filtering visible in any public code/docs. Open-weight models served without guardrails. | Risk for abuse |
| 16 | "VRF leader election" | **Unverifiable** | Described in pulse protocol. No source code. | Cannot confirm |
| 17 | "WASM-accelerated matmul" | **Unverifiable** | Referenced in pulse protocol and zkwasm repos exist. No integration code visible. | zkwasm tools are open-source but integration is not |

---

## 11. Threat Assessment for Financial Services

### 11.1 Risk Rating

| Risk Category | Severity | Likelihood | Overall |
|---|---|---|---|
| **Residential proxy abuse** (credential stuffing, ATO, fraud) | **HIGH** | **HIGH** | **CRITICAL** |
| **Anonymous AI inference** (phishing, social engineering content) | **MEDIUM** | **MEDIUM** | **MEDIUM** |
| **Unauthorized corporate network proxy** | **MEDIUM** | **LOW** | **LOW-MEDIUM** |
| **Employee device compromise** (opaque binary) | **LOW** | **LOW** | **LOW** |
| **Data exfiltration channel** | **LOW** | **LOW** | **LOW** |

### 11.2 Primary Threat: Residential Proxy Network

**The Hyperspace proxy capability creates a large-scale residential proxy network structurally identical to those used in financial fraud.** Key concerns:

1. **Scale**: Claimed 2M+ nodes. Even partial proxy adoption creates a massive exit node pool.
2. **IP quality**: Residential IPs are the most valuable proxy type for fraud — they bypass nearly all IP-reputation and geo-anomaly controls.
3. **Incentive alignment**: Node operators are incentivized to maximize proxy traffic with no documented quality controls or abuse prevention.
4. **Anonymity**: Consumers of the proxy service connect via P2P — no documented authentication or identity verification.
5. **Opaque controls**: Hyperspace may implement rate limits or filtering in the closed-source binary, but this cannot be verified and could be changed at any time.

### 11.3 Secondary Threat: Anonymous Uncensored Inference

The combination of anonymous P2P inference requests + no content filtering + residential IP proxy creates a full-stack fraud infrastructure:
- Generate phishing content via uncensored LLM
- Route attacks through residential proxy nodes
- All with pseudonymous identity

### 11.4 Detection Recommendations

**Network-level (firewall/proxy/SIEM):**
- Block or alert on DNS queries to `*.hyper.space`
- Monitor for persistent WebSocket connections on TCP 4002
- Flag ~90-second periodic beacon patterns
- Monitor for libp2p protocol negotiation strings

**Endpoint-level (EDR/asset management):**
- Detect `~/.hyperspace/` directory creation
- Alert on `hyperspace` or `aios-cli` process execution
- Monitor for listening sockets on TCP 4002 and TCP 8080
- Detect systemd services or LaunchAgents referencing hyperspace

**Fraud-defense (transaction monitoring):**
- Ingest known Hyperspace bootstrap node IPs (requires traffic analysis to obtain) into fraud scoring
- Monitor for login/transaction patterns consistent with residential proxy rotation
- If Hyperspace proxy consumer endpoints are identified, add to threat feeds

### 11.5 Limitations of This Analysis

1. **No source code available**: The core node software is closed-source. All implementation claims are unverifiable without binary reverse engineering or network traffic analysis.
2. **No dynamic analysis performed**: This analysis is based entirely on public documentation and repository contents. Running the binary or observing network traffic would provide substantially more IoCs.
3. **Rapidly evolving**: Changelogs show multiple releases per week. Capabilities may change between versions.
4. **No binary analysis**: The pre-compiled binary may contain capabilities not described in documentation, or may implement controls (rate limiting, content filtering) that are not publicly documented.

### 11.6 Recommended Next Steps

1. **Binary analysis**: Reverse engineer the `hyperspace` binary to validate claims and identify undocumented capabilities
2. **Network traffic analysis**: Run the node in a sandbox and capture all network traffic to identify actual endpoints, protocols, and communication patterns
3. **Proxy testing**: Determine how proxy consumers connect and what traffic types are actually proxied
4. **Bootstrap node identification**: Obtain actual IP addresses of bootstrap nodes for blocking/monitoring
5. **Ongoing monitoring**: Track the `hyperspaceai` GitHub org for new releases and capability changes
6. **SIGIL integration**: Add `*.hyper.space` domains and TCP 4002 to SIGIL's infrastructure signal mapping

---

*Analysis based on public repositories and documentation as of 2026-03-16. No binaries were executed. No network connections were made to the live Hyperspace network. Static analysis only.*
