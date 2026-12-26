// CF Borrowed-Exit Pack - minimal Worker skeleton v2
// Bindings: UUID (required), PROXYIP (landing host fallback).
// Fixes: WebSocket early data (Sec-WebSocket-Protocol), fragmented first
// packet, ArrayBuffer/Blob/string messages, and messages arriving while
// the outbound TCP stream is still connecting (previously dropped).
import { connect } from 'cloudflare:sockets';
const PLACEHOLDER_UUID = '00000000-0000-4000-8000-000000000000';
function normalizeUuid(value) {
  return String(value || '').trim().replace(/^["']|["']$/g, '').trim().toLowerCase();
}
function uuidToBytes(uuid) {
  const hex = normalizeUuid(uuid).replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}
function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0); out.set(b, a.length);
  return out;
}
// VLESS header: version(1) uuid(16) addonLen(1) addon(N) command(1)
// port(2) addrType(1) addr(...). {needMore:true}=fragmented, null=invalid.
function parseHeader(data, expectedUuidBytes) {
  if (data.length >= 1 && data[0] !== 0) return null;
  if (data.length < 17) return { needMore: true };
  if (!bytesEqual(data.slice(1, 17), expectedUuidBytes)) return null;
  if (data.length < 18) return { needMore: true };
  let offset = 18 + data[17];
  if (data.length < offset + 4) return { needMore: true };
  const command = data[offset];
  const port = (data[offset + 1] << 8) | data[offset + 2];
  const addrType = data[offset + 3];
  offset += 4;
  let host = '';
  if (addrType === 1) {
    if (data.length < offset + 4) return { needMore: true };
    host = Array.from(data.slice(offset, offset + 4)).join('.');
    offset += 4;
  } else if (addrType === 2) {
    if (data.length < offset + 1) return { needMore: true };
    const len = data[offset++];
    if (!len) return null;
    if (data.length < offset + len) return { needMore: true };
    host = new TextDecoder().decode(data.slice(offset, offset + len));
    offset += len;
  } else if (addrType === 3) {
    if (data.length < offset + 16) return { needMore: true };
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(((data[offset] << 8) | data[offset + 1]).toString(16));
      offset += 2;
    }
    host = parts.join(':');
  } else return null;
  if (!host || !port) return null;
  return { version: data[0], command, port, host, headerLen: offset };
}
// Early data: clients with ?ed= / max-early-data send the first VLESS packet
// base64url-encoded in Sec-WebSocket-Protocol instead of as a WS message.
// Old code ignored it, so the next payload message was parsed as the VLESS
// header and always failed with 'bad header or uuid'. Only accept it when
// it starts with version 0 + our UUID, so a plain subprotocol is ignored.
function decodeEarlyData(header, expectedUuidBytes) {
  if (!header) return null;
  const token = header.split(',')[0].trim();
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(token)) return null;
  try {
    let b64 = token.replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    if (!bytes.length || bytes[0] !== 0) return null;
    const checkLen = Math.min(bytes.length - 1, 16);
    if (checkLen > 0 && !bytesEqual(bytes.slice(1, 1 + checkLen), expectedUuidBytes.slice(0, checkLen))) return null;
    return { token, bytes };
  } catch { return null; }
}
async function toBytes(data) {
  if (typeof data === 'string') return new TextEncoder().encode(data);
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (data && typeof data.arrayBuffer === 'function') return new Uint8Array(await data.arrayBuffer());
  return new Uint8Array(0);
}
async function openStream(host, port, proxyIp) {
  try {
    const tcp = connect({ hostname: host, port });
    await tcp.opened;
    return tcp;
  } catch (err) {
    if (!proxyIp || proxyIp === host) throw err;
    const tcp = connect({ hostname: proxyIp, port });
    await tcp.opened;
    return tcp;
  }
}
function handleWebSocket(request, uuidBytes, proxyIp) {
  const pair = new WebSocketPair();
  const client = pair[0];
  const server = pair[1];
  server.accept();
  const early = decodeEarlyData(request.headers.get('sec-websocket-protocol'), uuidBytes);
  let pending = new Uint8Array(0);
  let writer = null;
  let headerDone = false;
  let closed = false;
  const closeBoth = (code, reason) => {
    if (closed) return; closed = true;
    try { server.close(code, reason); } catch {}
    if (writer) writer.close().catch(() => {});
  };
  async function process(chunk) {
    if (closed || !chunk.length) return;
    if (writer) { await writer.write(chunk); return; }
    if (headerDone) throw new Error('stream not ready');
    pending = concat(pending, chunk);
    if (pending.length > 65536) { closeBoth(1008, 'bad header or uuid'); return; }
    const header = parseHeader(pending, uuidBytes);
    if (!header) { closeBoth(1008, 'bad header or uuid'); return; }
    if (header.needMore) return;
    headerDone = true;
    const payload = pending.slice(header.headerLen);
    pending = new Uint8Array(0);
    const tcp = await openStream(header.host, header.port, proxyIp);
    writer = tcp.writable.getWriter();
    server.send(new Uint8Array([header.version, 0]));
    if (payload.length) await writer.write(payload);
    (async () => {
      const reader = tcp.readable.getReader();
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.length) server.send(value);
        }
      } catch {}
      closeBoth(1000, 'done');
    })();
  }
  let chain = Promise.resolve();
  const enqueue = (data) => {
    chain = chain.then(async () => process(await toBytes(data))).catch(() => closeBoth(1011, 'relay error'));
  };
  if (early) enqueue(early.bytes);
  server.addEventListener('message', (event) => enqueue(event.data));
  server.addEventListener('close', () => closeBoth(1000, 'client closed'));
  server.addEventListener('error', () => closeBoth(1011, 'websocket error'));
  const headers = { Upgrade: 'websocket', Connection: 'Upgrade' };
  if (early) headers['Sec-WebSocket-Protocol'] = early.token;
  return new Response(null, { status: 101, webSocket: client, headers });
}
// Temporary self-test page: UUID from URL fragment (never sent to server).
// Modes: normal, split, early. Remove after verification.
const TEST_HTML = '<!doctype html><meta charset=utf-8><title>vless-test</title><body><div id=r>RUNNING</div><script>'
+ 'var R=document.getElementById("r");window.onerror=function(m){R.textContent="RESULT FAIL script "+m};'
+ 'var q=new URLSearchParams(location.search);var uuid=location.hash.slice(1);var mode=q.get("mode")||"normal";'
+ 'var th=q.get("host")||"example.com";var tp=parseInt(q.get("port")||"80");'
+ 'var hex=uuid.replace(/-/g,"");var ub=[];for(var i=0;i<16;i++)ub.push(parseInt(hex.substr(i*2,2),16));'
+ 'var hb=[];for(var i=0;i<th.length;i++)hb.push(th.charCodeAt(i));'
+ 'var req="GET / HTTP/1.0\\r\\nHost: "+th+"\\r\\nConnection: close\\r\\n\\r\\n";var rb=[];for(var i=0;i<req.length;i++)rb.push(req.charCodeAt(i));'
+ 'var pkt=new Uint8Array([0].concat(ub,[0,1,tp>>8,tp&255,2,hb.length],hb,rb));'
+ 'function b64u(b){var s="";b.forEach(function(x){s+=String.fromCharCode(x)});return btoa(s).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/,"")}'
+ 'var url="wss://"+location.host+"/";var ws=(mode==="early")?new WebSocket(url,[b64u(pkt)]):new WebSocket(url);'
+ 'ws.binaryType="arraybuffer";var got="";var first=null;'
+ 'ws.onopen=function(){R.textContent="OPEN mode="+mode+" target="+th+":"+tp;if(mode==="normal")ws.send(pkt);if(mode==="split"){ws.send(pkt.slice(0,10));setTimeout(function(){ws.send(pkt.slice(10))},300)}};'
+ 'ws.onmessage=function(e){var b=new Uint8Array(e.data);if(first===null)first=Array.from(b.slice(0,2)).join(",");got+=new TextDecoder().decode(b);'
+ 'if(got.indexOf("HTTP/")>=0)R.textContent="RESULT PASS mode="+mode+" first="+first+" "+got.slice(got.indexOf("HTTP/"),got.indexOf("HTTP/")+40);else R.textContent="MSG mode="+mode+" first="+first+" len="+got.length};'
+ 'ws.onclose=function(e){if(R.textContent.indexOf("PASS")<0)R.textContent="RESULT FAIL mode="+mode+" close="+e.code+" "+e.reason+" gotlen="+got.length+" first="+first};'
+ 'ws.onerror=function(){if(R.textContent.indexOf("PASS")<0)R.textContent="RESULT FAIL mode="+mode+" onerror gotlen="+got.length};'
+ 'setTimeout(function(){if(R.textContent.indexOf("RESULT")<0)R.textContent="RESULT FAIL mode="+mode+" timeout state="+R.textContent+" gotlen="+got.length},15000);'
+ '<\\/script>';
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const uuid = normalizeUuid(env.UUID || env.uuid);
    const uuidBytes = uuidToBytes(uuid);
    const proxyIp = String(env.PROXYIP || env.proxyip || '').trim();
    if (url.pathname === '/__vless_test') {
      return new Response(TEST_HTML, { headers: { 'content-type': 'text/html;charset=utf-8', 'cache-control': 'no-store' } });
    }
    const upgrade = (request.headers.get('upgrade') || '').toLowerCase();
    if (!upgrade.includes('websocket')) {
      return new Response('<!doctype html><meta charset=utf-8><title>Home</title><h1>Home</h1><p>Welcome.</p>', { headers: { 'content-type': 'text/html;charset=utf-8' } });
    }
    if (!uuidBytes || uuid === PLACEHOLDER_UUID) {
      return new Response('server not configured', { status: 500 });
    }
    return handleWebSocket(request, uuidBytes, proxyIp);
  }
};
