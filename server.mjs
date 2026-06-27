import { createServer } from 'http'
import crypto from 'crypto'

const PORT = 1337;

// ──────────────────────────────────────────────────────────────────────────────
//  WebSocket protocol background
// ──────────────────────────────────────────────────────────────────────────────
//
// Every WebSocket message travels in one or more *frames*.  A frame looks like
// this on the wire:
//
//    0                   1                   2                   3
//    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//   ┌─┐─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┬─┐
//   │F│R│R│R│ opcode  │M│  payload len  │  extended length (16 or 64)   │
//   │I│S│S│S│  (4)    │A│     (7)       │  (only if len==126 or 127)    │
//   │N│V│V│V│         │S│               │                               │
//   │ │1│2│3│         │K│               │                               │
//   └─┘─┴─┴─┴─────────┴─┴───────────────┴───────────────────────────────┘
//   │   mask key (4 bytes, only if MASK=1)  │  payload data ...          │
//   └───────────────────────────────────────┴────────────────────────────┘
//
// Key rules:
//   - Client→server frames MUST have MASK=1 (bit 7 of byte 1).
//   - Server→client frames MUST have MASK=0.
//   - The payload is XOR'd byte-by-byte with the 4-byte mask key.
//   - FIN=1 means "last fragment"; FIN=0 means "more fragments follow".
//   - The opcode tells us what the frame contains.
// ──────────────────────────────────────────────────────────────────────────────

// ── Well-known GUID used in the WebSocket handshake ─────────────────────────
// The server concatenates the client's Sec-WebSocket-Key with this magic GUID,
// SHA-1 hashes it, and sends back the base64 digest as Sec-WebSocket-Accept.
// This proves the server actually understands WebSocket (not an HTTP proxy).
const WS_MAGIC_STRING = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

// ── Opcodes ─────────────────────────────────────────────────────────────────
// The lower 4 bits of the first byte tell us what *kind* of frame this is.
//   0x0-0x7  → data frames
//   0x8-0xF  → control frames (must have FIN=1, must not be fragmented)
const OPCODE = {
  CONTINUATION: 0x0,  // fragment follow-up
  TEXT:         0x1,  // UTF-8 text
  BINARY:       0x2,  // raw binary
  CLOSE:        0x8,  // connection close
  PING:         0x9,  // keep-alive probe
  PONG:         0xA,  // keep-alive response
};

// ── Close-status codes ──────────────────────────────────────────────────────
// When sending a CLOSE frame, the first 2 bytes of the payload are a status
// code that tells the peer *why* the connection is closing.
const CLOSE_CODE = {
  NORMAL:           1000,  // normal closure
  GOING_AWAY:       1001,  // server shutting down / client navigating away
  PROTOCOL_ERROR:   1002,  // endpoint received malformed data
  UNSUPPORTED_DATA: 1003,  // received data type it can't accept (e.g. binary-only server got text)
  NO_STATUS:        1005,  // must NOT be sent; reserved for cases where no code was provided
  ABNORMAL:         1006,  // must NOT be sent; connection closed without a CLOSE frame
  POLICY_VIOLATION: 1008,  // generic policy violation
  TOO_LARGE:        1009,  // message too big to process
};

// ── Bit-mask helpers ─────────────────────────────────────────────────────────
//
// The frame's first byte has this layout:
//   bit 7 (0x80)  = FIN (1 = last fragment, 0 = more to come)
//   bits 6-4      = RSV1-3 (reserved for extensions, must be 0)
//   bits 3-0      = opcode
//
// The frame's second byte:
//   bit 7 (0x80)  = MASK (1 = mask key present, 0 = no mask)
//   bits 6-0      = payload length (0-127)
//
// If length is 126, the *real* length is in the next 2 bytes (16-bit).
// If length is 127, the *real* length is in the next 8 bytes (64-bit).
//
const FIRST_BIT = 0x80;     // 128 — FIN flag (final fragment) or MASK flag
const OPCODE_MASK = 0x0F;    // lower 4 bits → opcode
const LEN_MASK = 0x7F;      // lower 7 bits → payload length
const MASK_KEY_BYTES = 4;    // mask key is always 4 bytes

const LEN_16_MARKER = 126;   // "length is 16-bit extended"
const LEN_64_MARKER = 127;   // "length is 64-bit extended"
const MAX_16BIT = 0xFFFF;    // max value that fits in 16 bits

const HEARTBEAT_MS = 30_000; // ping interval

// ──────────────────────────────────────────────────────────────────────────────
//  Connected-client registry
// ──────────────────────────────────────────────────────────────────────────────
// We keep a Set of every active socket so we can broadcast messages
// to all connected clients at once.
const clients = new Set();

// ──────────────────────────────────────────────────────────────────────────────
//  Handshake  (HTTP → WebSocket upgrade)
// ──────────────────────────────────────────────────────────────────────────────
//
// The client sends an HTTP GET with these headers:
//   GET /chat HTTP/1.1
//   Upgrade: websocket
//   Connection: Upgrade
//   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
//   Sec-WebSocket-Version: 13
//
// Our response proves we understand the WebSocket protocol:
//   HTTP/1.1 101 Switching Protocols
//   Upgrade: websocket
//   Connection: Upgrade
//   Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
//
// The "accept" value is SHA-1( client_key + magic_guid ) base64-encoded.
// Once the client receives this, both sides know the other is WebSocket-aware
// and they can start sending frames over the raw TCP socket.
//
function buildUpgradeHeaders(key) {
  const accept = crypto
    .createHash('sha1')
    .update(key + WS_MAGIC_STRING)
    .digest('base64');

  return [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${accept}`,
    '',
    '',
  ].join('\r\n');
}

// ──────────────────────────────────────────────────────────────────────────────
//  Frame encoding  (server → client)
// ──────────────────────────────────────────────────────────────────────────────
//
// Server→client frames have MASK=0 (bit 7 of byte 1 is 0).
// The payload length fits in:
//   - 7 bits          if ≤ 125
//   - 2+16 bits       if 126..65535   (byte 1 = 126, then 2 extra bytes)
//   - 2+64 bits       if > 65535      (byte 1 = 127, then 8 extra bytes)
//
function encodeFrame(payload, opcode = OPCODE.TEXT) {
  const buf = Buffer.from(payload);
  const len = buf.length;

  // Decide header size:
  //   length ≤ 125  → 2 bytes header
  //   length ≤ 65535 → 4 bytes header (2 marker + 2 length)
  //   otherwise       → 10 bytes header (2 marker + 8 length)
  let hdrSize = 2;
  if (len > 125) hdrSize = len > MAX_16BIT ? 10 : 4;

  const frame = Buffer.allocUnsafe(hdrSize + len);
  let off = 0;  // current write offset into the frame buffer

  // ── Byte 0: FIN | RSV | opcode ──
  //    FIN=1 (we don't fragment small messages), RSV=000, opcode = whatever was passed
  frame[off++] = FIRST_BIT | opcode;

  // ── Byte 1+: payload length ──
  //    Server→client: MASK bit = 0, so byte 1 is just the raw length (or marker)
  if (len <= 125) {
    // Tiny payload: length fits in 7 bits right here
    frame[off++] = len;
  } else if (len <= MAX_16BIT) {
    // Medium payload: byte 1 = 126 ("look at next 2 bytes"), then 2-byte length
    frame[off++] = LEN_16_MARKER;
    frame.writeUInt16BE(len, off);    // big-endian 16-bit length
    off += 2;
  } else {
    // Large payload: byte 1 = 127 ("look at next 8 bytes"), then 8-byte length
    frame[off++] = LEN_64_MARKER;
    frame.writeBigUInt64BE(BigInt(len), off);  // big-endian 64-bit length
    off += 8;
  }

  // ── Payload ──
  //    Copy the raw message bytes after the header
  frame.set(buf, off);
  return frame;
}

// ──────────────────────────────────────────────────────────────────────────────
//  Frame decoding  (client → server)
// ──────────────────────────────────────────────────────────────────────────────
//
// Client→server frames have MASK=1, so after reading header + mask key + payload
// we must XOR each payload byte with the mask key to recover the original data.
//
// Because TCP is a *stream* protocol, we might get a partial read — only part
// of a frame arrived.  `tryDecodeFrame` returns `null` if it needs more bytes,
// and the caller (the buffering loop in onSocketReadable) will wait for more.
//
/**
 * Try to decode one complete WebSocket frame from the front of `buffer`.
 *
 * @param {Buffer} buffer - raw bytes accumulated so far
 * @returns {{ consumed: number, fin: boolean, opcode: number, payload: Buffer } | null}
 *   null means "need more bytes to complete the frame"
 */
function tryDecodeFrame(buffer) {
  // Every frame is at least 2 bytes (FIN/opcode + length/mask)
  if (buffer.length < 2) return null;

  const b0 = buffer[0];
  const b1 = buffer[1];

  // ── Parse byte 0 ──
  const fin = (b0 & FIRST_BIT) !== 0;  // true = this is the last fragment
  const opcode = b0 & OPCODE_MASK;      // isolate lower 4 bits

  // ── Parse byte 1 ──
  const hasMask = (b1 & FIRST_BIT) !== 0;  // true = a 4-byte mask key follows the header
  let len = b1 & LEN_MASK;                   // advertised payload length (7 bits)

  // ── Determine actual header length ──
  let hdrLen = 2;  // base header is 2 bytes

  if (len === LEN_16_MARKER) {
    // Byte 1 said 126 → the next 2 bytes hold the real length
    if (buffer.length < 4) return null;
    len = buffer.readUInt16BE(2);  // big-endian 16-bit length
    hdrLen = 4;
  } else if (len === LEN_64_MARKER) {
    // Byte 1 said 127 → the next 8 bytes hold the real length
    if (buffer.length < 10) return null;
    len = Number(buffer.readBigUInt64BE(2));  // big-endian 64-bit length
    hdrLen = 10;
  }
  // else: length stays as-is (0-125), header stays 2 bytes

  // ── Account for the mask key ──
  if (hasMask) hdrLen += MASK_KEY_BYTES;

  // ── Do we have the whole frame? ──
  const total = hdrLen + len;
  if (buffer.length < total) return null;  // incomplete, come back later

  // ── Extract mask key (last 4 bytes of header) ──
  const maskKey = hasMask
    ? buffer.subarray(hdrLen - MASK_KEY_BYTES, hdrLen)
    : null;

  // ── Extract raw (masked) payload ──
  const rawPayload = buffer.subarray(hdrLen, total);

  // ── Unmask in-place ──────────────────────────────────────────────────
  // XOR each byte of the payload with the corresponding mask key byte.
  // The mask key repeats: key[0], key[1], key[2], key[3], key[0], ...
  // Because .subarray() shares memory with the original buffer, this
  // mutates our internal buffer — which is fine since we've already
  // consumed those bytes and won't look at them again.
  if (maskKey) {
    for (let i = 0; i < len; i++) {
      rawPayload[i] ^= maskKey[i & 3];  // i & 3 ≡ i % 4
    }
  }

  // Return frame info + how many bytes we consumed from the input buffer
  return { consumed: total, fin, opcode, payload: rawPayload };
}

// ──────────────────────────────────────────────────────────────────────────────
//  Control-frame helpers
// ──────────────────────────────────────────────────────────────────────────────

// Send a PING frame (empty payload).  The peer MUST reply with a PONG.
function sendPing(socket) {
  socket.write(encodeFrame(Buffer.alloc(0), OPCODE.PING));
}

// Reply to a PING with a PONG, echoing the same payload.
function sendPong(socket, payload) {
  socket.write(encodeFrame(payload, OPCODE.PONG));
}

// Send a CLOSE frame and then half-close the TCP connection.
// The payload of a CLOSE frame is: [2-byte status code][optional reason string].
function closeConnection(socket, code = CLOSE_CODE.NORMAL, reason = '') {
  if (socket._closing) return;  // prevent double-close
  socket._closing = true;

  const reasonBuf = Buffer.from(reason, 'utf-8');
  const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);   // first 2 bytes = status code
  reasonBuf.copy(payload, 2);       // remaining bytes = human-readable reason

  try {
    socket.write(encodeFrame(payload, OPCODE.CLOSE));
  } catch {
    // socket already dead, nothing we can do
  }
  socket.end();  // half-close TCP (we're done writing)
}

// ──────────────────────────────────────────────────────────────────────────────
//  Heartbeat  (ping/pong)
// ──────────────────────────────────────────────────────────────────────────────
//
// WebSocket has no built-in keep-alive mechanism at the protocol level, so
// we implement one ourselves: every 30 seconds we send a PING frame.  The
// peer must reply with a PONG.  If we don't get a PONG before the next PING,
// we assume the connection is dead and clean it up.
//
// This is important because:
//   - TCP doesn't always tell you when a client disconnected (e.g. Wi-Fi drop)
//   - Without a heartbeat, dead connections accumulate ("zombie sockets")
//
function startHeartbeat(socket) {
  socket._alive = true;  // optimistic: assume alive until proven otherwise

  // Mark alive when we receive a PONG
  socket.on('pong', () => { socket._alive = true; });

  // Check every HEARTBEAT_MS
  socket._hbTimer = setInterval(() => {
    if (!socket._alive) {
      // No PONG since last check → connection is stale
      closeConnection(socket, CLOSE_CODE.GOING_AWAY, 'timeout');
      socket.destroy();
      return;
    }
    // Still alive — send a new PING and flip to "not yet confirmed"
    socket._alive = false;
    sendPing(socket);
  }, HEARTBEAT_MS);

  // unref() so the timer doesn't keep the Node process alive if everything
  // else has shut down.  This lets the server exit naturally.
  socket._hbTimer.unref();
}

function stopHeartbeat(socket) {
  clearInterval(socket._hbTimer);
  socket.removeAllListeners('pong');
}

// ──────────────────────────────────────────────────────────────────────────────
//  Broadcasting
// ──────────────────────────────────────────────────────────────────────────────
//
// Send a JavaScript object (as JSON) to every connected client.
// The `exclude` parameter lets us skip the original sender so they don't
// receive their own message twice.
//
function broadcast(data, exclude = null) {
  // Pre-encode once — same bytes go to every client
  const frame = encodeFrame(JSON.stringify(data));
  for (const client of clients) {
    if (client !== exclude && client.writable) {
      client.write(frame);
    }
  }
}

// ──────────────────────────────────────────────────────────────────────────────
//  Application message handling
// ──────────────────────────────────────────────────────────────────────────────
//
// This is where *your* business logic lives.  Once the frame layer has
// reassembled a complete message (possibly from several fragments), it
// calls `handleMessage` with the decoded payload and the original opcode.
//
// Currently we:
//   - Parse text payloads as JSON, echo them back with metadata, then
//     broadcast them to all other clients.
//   - Echo binary payloads verbatim.
//
// You can replace this function to implement your own protocol.
//
function handleMessage(socket, payload, opcode) {
  if (opcode === OPCODE.TEXT) {
    let parsed;
    try {
      parsed = JSON.parse(payload.toString('utf-8'));
    } catch {
      // If it's not valid JSON, wrap it in a `raw` field
      parsed = { raw: payload.toString('utf-8') };
    }

    const response = {
      ...parsed,
      serverReceivedAt: new Date().toISOString(),
      clientsConnected: clients.size,
    };

    // Echo back to sender
    socket.write(encodeFrame(JSON.stringify(response)));

    // Also relay to everyone else (broadcast)
    broadcast({ from: 'broadcast', message: parsed, timestamp: response.serverReceivedAt }, socket);

  } else if (opcode === OPCODE.BINARY) {
    socket.write(encodeFrame(payload, OPCODE.BINARY));
  }
}

// ──────────────────────────────────────────────────────────────────────────────
//  Frame-level processing  (the "read loop")
// ──────────────────────────────────────────────────────────────────────────────
//
// Node's socket emits a `readable` event whenever new data arrives.
// Because TCP is a stream, we accumulate all incoming bytes in `socket._fb`
// (a "frame buffer") and then try to extract complete frames one at a time.
//
// The loop:
//   1. Read whatever bytes are available from the OS.
//   2. Append them to our buffer.
//   3. Try to decode one frame from the front of the buffer.
//      - If we get a frame back, slice it off the buffer and route it.
//      - If we get null, we need more bytes — wait for the next `readable`.
//   4. Repeat until no more complete frames can be extracted.
//
function onSocketReadable(socket) {
  try {
    const chunk = socket.read();
    if (chunk === null) return;  // no data yet (unlikely in 'readable', but safe)

    // ── Append new bytes to our per-socket frame buffer ──
    // Avoid a pointless concat when the buffer is still empty
    socket._fb = socket._fb.length === 0 ? chunk : Buffer.concat([socket._fb, chunk]);

    // ── Extract frames until the buffer is too small ──
    while (socket._fb.length >= 2) {  // need at least 2 bytes for base header
      const frame = tryDecodeFrame(socket._fb);
      if (frame === null) break;  // incomplete frame — wait for more data

      // Remove the consumed bytes from the front of the buffer
      socket._fb = socket._fb.subarray(frame.consumed);

      // Route the frame to the appropriate handler.
      // If routeFrame returns false, the connection has been closed.
      if (!routeFrame(socket, frame)) return;
    }
  } catch (err) {
    console.error(`[error] ${err.message}`);
    closeConnection(socket, CLOSE_CODE.ABNORMAL);
  }
}

// ──────────────────────────────────────────────────────────────────────────────
//  Frame routing
// ──────────────────────────────────────────────────────────────────────────────
//
// Once we have a complete, decoded frame, `routeFrame` decides what to do
// with it based on the opcode and the FIN flag.
//
// Data frames (TEXT / BINARY) can be *fragmented*: a large message may be
// split into multiple frames where only the first has a real opcode and the
// rest are CONTINUATION frames.  The FIN bit on the last fragment marks the
// end of the message.
//
// Control frames (CLOSE / PING / PONG) must NEVER be fragmented and can
// appear between fragments of a data message.
//
/**
 * @returns {boolean}  false → the socket should be considered closed
 */
function routeFrame(socket, { fin, opcode, payload }) {

  // ── Control frames ────────────────────────────────────────────────
  // Opcodes 0x8-0xF are control frames.  They're handled immediately
  // regardless of any in-progress fragmentation.
  if (opcode >= 0x8) return handleControl(socket, opcode, payload);

  // ── Data frames ───────────────────────────────────────────────────
  if (opcode === OPCODE.TEXT || opcode === OPCODE.BINARY) {

    if (!fin) {
      // FIN=0 means "this is NOT the last fragment".
      // Start buffering fragments until we see the one with FIN=1.
      socket._fragments = [payload];
      socket._fragOpcode = opcode;  // remember whether it's text or binary
      return true;
    }

    // FIN=1 with TEXT/BINARY opcode → single-frame message, no fragmentation
    handleMessage(socket, payload, opcode);
    return true;
  }

  // ── Continuation frames ───────────────────────────────────────────
  // Opcode 0x0 means "more data for a previously-started fragmented message".
  if (opcode === OPCODE.CONTINUATION) {
    if (socket._fragOpcode === undefined) {
      // We received a CONTINUATION without seeing a TEXT/BINARY start frame.
      // This is a protocol violation — the spec says we must drop the connection.
      closeConnection(socket, CLOSE_CODE.PROTOCOL_ERROR, 'unexpected continuation');
      return false;
    }

    socket._fragments.push(payload);

    if (fin) {
      // FIN=1 → this is the last fragment.  Join all fragments and process.
      const assembled = Buffer.concat(socket._fragments);
      const originalOpcode = socket._fragOpcode;
      socket._fragments = undefined;
      socket._fragOpcode = undefined;
      handleMessage(socket, assembled, originalOpcode);
    }
    // else: more fragments still to come, keep buffering
    return true;
  }

  // Unknown opcode — just ignore it (spec says "must not fail the connection")
  return true;
}

// ──────────────────────────────────────────────────────────────────────────────
//  Control frame handlers
// ──────────────────────────────────────────────────────────────────────────────
function handleControl(socket, opcode, payload) {
  switch (opcode) {

    case OPCODE.CLOSE:
      // The peer wants to close.  Extract the status code and reason,
      // log them, then reply with our own CLOSE and tear down the socket.
      let code = CLOSE_CODE.NO_STATUS;
      let reason = '';
      if (payload.length >= 2) {
        code = payload.readUInt16BE(0);
        reason = payload.subarray(2).toString('utf-8');
      }
      console.log(`[close] code=${code} reason="${reason}"`);
      closeConnection(socket, CLOSE_CODE.NORMAL);
      return false;  // signal that the socket is dead

    case OPCODE.PING:
      // RFC 6455 requires: on PING, reply with a PONG echoing the same payload.
      sendPong(socket, payload);
      return true;

    case OPCODE.PONG:
      // The peer responded to our PING.  Notify the heartbeat system.
      socket.emit('pong');
      return true;

    default:
      return true;
  }
}

// ──────────────────────────────────────────────────────────────────────────────
//  Socket lifecycle
// ──────────────────────────────────────────────────────────────────────────────
//
// Called when the HTTP server fires an `upgrade` event (i.e. a client
// requests a WebSocket connection).
//
function onUpgrade(req, socket) {
  const key = req.headers['sec-websocket-key'];
  console.log(`[connect] ${req.socket.remoteAddress}`);

  // 1. Complete the HTTP→WS handshake
  socket.write(buildUpgradeHeaders(key));

  // 2. Register this socket so broadcast can reach it
  clients.add(socket);

  // 3. Initialise per-socket state
  socket._fb = Buffer.alloc(0);      // raw byte buffer  (see onSocketReadable)
  socket._fragments = undefined;      // pending fragments (see routeFrame)
  socket._fragOpcode = undefined;     // opcode of the first fragment
  socket._closing = false;            // prevent double-close

  // 4. Wire up event handlers
  socket.on('readable', () => onSocketReadable(socket));

  socket.on('close', () => {
    clients.delete(socket);
    stopHeartbeat(socket);
    console.log(`[disconnect] clients: ${clients.size}`);
  });

  socket.on('error', (err) => {
    console.error(`[socket error] ${err.message}`);
    clients.delete(socket);
    stopHeartbeat(socket);
  });

  // 5. Start sending PING probes to detect dead connections
  startHeartbeat(socket);
}

// ──────────────────────────────────────────────────────────────────────────────
//  Server bootstrap
// ──────────────────────────────────────────────────────────────────────────────

const server = createServer((_req, res) => {
  // Regular HTTP requests (not WebSocket upgrades) get a plain-text response.
  // This is useful for health checks or just confirming the server is alive.
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('WebSocket server running\n');
});

// The `upgrade` event fires when a client sends an HTTP Upgrade request
// (which is how every WebSocket connection starts).
server.on('upgrade', onUpgrade);

server.listen(PORT, () => console.log(`Listening on ws://localhost:${PORT}`));
