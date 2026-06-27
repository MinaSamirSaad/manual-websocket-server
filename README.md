# WebSocket Server — Manual Frame Implementation

A zero-dependency WebSocket server built from scratch in Node.js. Every frame byte is parsed and encoded by hand — no `ws` library, no abstractions, just raw TCP sockets and bitwise operations.

## Why this exists

To understand how WebSocket *actually* works under the hood. The WebSocket protocol (RFC 6455) is a thin framing layer on top of TCP. This project implements every part of that layer manually:

- **Frame encoding/decoding** — the FIN bit, opcodes, MASK flag, extended length, XOR unmasking
- **Handshake** — SHA-1 digest with the magic GUID to upgrade HTTP to WebSocket
- **Fragmentation** — reassembling messages split across multiple frames via continuation frames
- **Control frames** — PING/PONG heartbeat, CLOSE with status codes
- **Broadcasting** — fan-out JSON messages to all connected clients

## Quick start

```bash
node server.mjs
```

Open `index.html` in a browser (or several). Every client receives a broadcast when any client sends a message.

## Architecture

```
TCP socket → readable event → buffer accumulation
                                   ↓
                          tryDecodeFrame()  ← parse frame header & unmask
                                   ↓
                            routeFrame()    ← dispatch by opcode
                                   ↓
                    ┌──────────────┼──────────────┐
                    ▼              ▼              ▼
              handleControl   handleMessage   fragment buffer
              (close/ping/    (your business   (continuation
               pong)           logic)          assembly)
```

### Key files

| File | Role |
|---|---|
| `server.mjs` | Full server — handshake, frame parsing, heartbeat, broadcast |
| `index.html` | Demo client with colour-coded log, reconnect, broadcast display |

## Protocol details implemented

| Feature | Status |
|---|---|
| **Handshake** (`Sec-WebSocket-Accept` via SHA-1) | ✅ |
| **Text frames** (opcode `0x1`) | ✅ |
| **Binary frames** (opcode `0x2`) | ✅ |
| **Fragmentation** (FIN bit + continuation frames) | ✅ |
| **Close handshake** (status codes 1000–1009) | ✅ |
| **Ping / Pong** (heartbeat every 30 s) | ✅ |
| **Extended length** (16-bit and 64-bit payloads) | ✅ |
| **Masking / unmasking** (XOR with 4-byte key) | ✅ |
| **Broadcast** (message relay to all peers) | ✅ |
| **Connection tracking** (live `clients` count) | ✅ |
| **Per-socket error isolation** | ✅ |

## Frame wire format

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
├─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┼─┤
│F│R│R│R│ opcode  │M│  payload len  │  extended length (16 or 64)   │
│I│S│S│S│  (4)    │A│     (7)       │  (if len==126 or 127)         │
│N│V│V│V│         │S│               │                               │
└─┘─┴─┴─┴─────────┴─┴───────────────┴───────────────────────────────┘
│   mask key (4 bytes, only if MASK=1)  │  payload data ...          │
└───────────────────────────────────────┴────────────────────────────┘
```

## License

MIT
