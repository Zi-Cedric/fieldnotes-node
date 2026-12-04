// Fieldnotes — a small reading-journal web app.
// The public surface is a static journal page. A private, UUID-authenticated
// VLESS-over-WebSocket endpoint lives on a non-obvious path for the owner only.
'use strict';

const http = require('http');
const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

let cfg = {};
try { cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8')); } catch (e) { /* env-only */ }
const UUID_STR = (process.env.VLESS_UUID || cfg.uuid || '').toLowerCase();
const WS_PATH = process.env.WS_PATH || cfg.wsPath || '/assets/journal-sync';
const PORT = parseInt(process.env.PORT || cfg.port || '3000', 10);

const uuidBytes = Buffer.from(UUID_STR.replace(/-/g, ''), 'hex');
const coverPage = fs.readFileSync(path.join(__dirname, 'index.html'));

const server = http.createServer((req, res) => {
  // Everything non-upgrade is just the journal site.
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=300' });
  res.end(coverPage);
});

// ---- minimal WebSocket framing (RFC 6455), server side ----
function wsAccept(key) {
  return crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}
function wsEncode(data) {
  const len = data.length;
  let head;
  if (len < 126) { head = Buffer.from([0x82, len]); }
  else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x82; head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[0] = 0x82; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([head, data]);
}
// Incremental frame parser; cb(payloadBuffer) per complete message (binary/text reassembled).
function makeFrameParser(onMessage, onPing, onClose) {
  let buf = Buffer.alloc(0);
  let frags = [];
  return (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const op = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      const maskOff = off;
      if (masked) off += 4;
      if (buf.length < off + len) return;
      let payload = buf.slice(off, off + len);
      if (masked) {
        const mask = buf.slice(maskOff, maskOff + 4);
        payload = Buffer.from(payload);
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      }
      buf = buf.slice(off + len);
      if (op === 0x8) { onClose(); return; }
      if (op === 0x9) { onPing(payload); continue; }
      if (op === 0xA) continue;
      frags.push(payload);
      if (fin) { onMessage(Buffer.concat(frags)); frags = []; }
    }
  };
}

// ---- VLESS header parsing ----
function parseVlessHead(buf) {
  if (buf.length < 24) return null; // need more data
  if (buf[0] !== 0x00) throw new Error('bad version');
  if (!buf.slice(1, 17).equals(uuidBytes)) throw new Error('bad uuid');
  let off = 17;
  const addonLen = buf[off]; off += 1 + addonLen;
  if (buf.length < off + 4) return null;
  const cmd = buf[off]; off += 1;
  if (cmd !== 0x01) throw new Error('only TCP supported');
  const port = buf.readUInt16BE(off); off += 2;
  const atyp = buf[off]; off += 1;
  let host;
  if (atyp === 0x01) { if (buf.length < off + 4) return null; host = [...buf.slice(off, off + 4)].join('.'); off += 4; }
  else if (atyp === 0x02) {
    if (buf.length < off + 1) return null;
    const dl = buf[off]; off += 1;
    if (buf.length < off + dl) return null;
    host = buf.slice(off, off + dl).toString('utf8'); off += dl;
  } else if (atyp === 0x03) {
    if (buf.length < off + 16) return null;
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(buf.readUInt16BE(off + i * 2).toString(16));
    host = parts.join(':'); off += 16;
  } else throw new Error('bad atyp');
  return { host, port, rest: buf.slice(off) };
}

server.on('upgrade', (req, socket, head) => {
  const urlPath = (req.url || '').split('?')[0];
  const key = req.headers['sec-websocket-key'];
  if (urlPath !== WS_PATH || !key) { socket.destroy(); return; }
  const accept = wsAccept(key);
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );

  let upstream = null;
  let headBuf = Buffer.alloc(0);
  let established = false;
  let firstReplySent = false;

  const sendWs = (data) => {
    let payload = data;
    if (!firstReplySent) { payload = Buffer.concat([Buffer.from([0x00, 0x00]), data]); firstReplySent = true; }
    socket.write(wsEncode(payload));
  };

  const feed = (msg) => {
    if (established) { upstream.write(msg); return; }
    headBuf = Buffer.concat([headBuf, msg]);
    let parsed;
    try { parsed = parseVlessHead(headBuf); } catch (e) { socket.destroy(); return; }
    if (!parsed) return;
    established = true;
    upstream = net.connect(parsed.port, parsed.host, () => {
      if (parsed.rest.length) upstream.write(parsed.rest);
    });
    upstream.on('data', (d) => { try { sendWs(d); } catch (e) { /* closed */ } });
    upstream.on('end', () => socket.end());
    upstream.on('error', () => socket.destroy());
  };

  // VLESS early-data: first payload may ride in the Sec-WebSocket-Protocol header.
  const proto = req.headers['sec-websocket-protocol'];
  if (proto) {
    try {
      const early = Buffer.from(proto.split(',')[0].trim().replace(/-/g, '+').replace(/_/g, '/'), 'base64');
      if (early.length) feed(early);
    } catch (e) { /* ignore malformed early data */ }
  }
  if (head && head.length) feed(head);

  const parse = makeFrameParser(
    (msg) => { if (established) upstream.write(msg); else feed(msg); },
    (p) => { // ping -> pong (opcode 0xA)
      const pong = Buffer.from(p);
      const h = pong.length < 126 ? Buffer.from([0x8a, pong.length]) : Buffer.from([0x8a, 126, 0, pong.length]);
      socket.write(Buffer.concat([h, pong]));
    },
    () => { if (upstream) upstream.destroy(); socket.end(); }
  );
  socket.on('data', parse);
  socket.on('error', () => { if (upstream) upstream.destroy(); });
  socket.on('end', () => { if (upstream) upstream.destroy(); });
});

server.listen(PORT, () => { console.log('fieldnotes listening on ' + PORT); });
