// LBC browser UI. Talks only to the local daemon over /ws (spec §8). No build step, no deps.
const $ = (id) => document.getElementById(id);
const MAX_LEN = 2000;
// codec2 mode -> [frame ms, bytes/frame] (spec §6.1)
const MODES = { '3200': [20, 8], '2400': [20, 6], '1600': [40, 8], '1400': [40, 7], '1300': [40, 7], '1200': [40, 6], '700C': [40, 4] };
const PROFILES = { // spec §4.6 presets for the fields the UI exposes
  lan: { mtu: 1200, rate_bps: 0, voice_mode: '3200', voice_bundle_ms: 40 },
  broadband: { mtu: 1200, rate_bps: 0, voice_mode: '3200', voice_bundle_ms: 60 },
  satcom: { mtu: 576, rate_bps: 16000, voice_mode: '1600', voice_bundle_ms: 160 },
  narrow: { mtu: 256, rate_bps: 2400, voice_mode: '1200', voice_bundle_ms: 320 },
};
const NO_VOICE = 'Voice unavailable: libcodec2 is not installed on the daemon host';

// ---------- state ----------
const S = {
  ws: null, wsUp: false, everUp: false, retry: 0, retryAt: 0, snap: false,
  conn: { state: 'disconnected' }, me: {}, users: new Map(), channels: [],
  convs: new Map(), pending: new Map(), unread: new Map(),
  call: null, callStart: 0, floors: new Map(), settings: {}, link: null, voice: false, discovered: [], serving: null,
  cur: null, wantJoin: null, fromScreen: false, pttHeld: false, pttCid: null, pttKey: false,
};
let msgDirty = true, lastRenderedConv = null;
const same = (a, b) => a != null && b != null && String(a) === String(b);
const isMe = (uid) => same(uid, S.me.uid);

// ---------- DOM helper (text only, never innerHTML) ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
function toast(text, kind = '') {
  const t = h('div', { class: `toast ${kind}` }, text);
  $('toasts').append(t);
  setTimeout(() => t.remove(), kind === 'err' ? 7000 : 4000);
}
const userName = (uid) => isMe(uid) ? (S.me.name || 'me') : (S.users.get(Number(uid))?.name ?? `#${uid}`);
const shortFp = (fp) => (fp || '').split('-').slice(0, 2).join('');
// Display names shared by two or more online users: those get their short fingerprint shown
// next to the name so one cannot impersonate another by picking the same name.
let dupNames = new Set();
function updateDupNames() {
  const seen = new Set(); dupNames = new Set();
  for (const u of S.users.values()) {
    if (!u.online && !isMe(u.uid)) continue;
    const n = isMe(u.uid) ? (S.me.name || u.name) : u.name;
    if (seen.has(n)) dupNames.add(n); else seen.add(n);
  }
}
const fpOf = (uid) => isMe(uid) ? S.me.fp : S.users.get(Number(uid))?.fp;
// name as an isolated <bdi>, plus the short fingerprint when the name is ambiguous
function nameEl(uid, name = userName(uid)) {
  const fp = fpOf(uid);
  return [h('bdi', { class: 'uname', dir: 'auto' }, name),
    dupNames.has(name) && fp ? h('span', { class: 'fptag mono', title: fp }, shortFp(fp)) : null];
}
const fmtBps = (b) => b == null ? '–' : b >= 10000 ? `${(b / 1000).toFixed(0)}k` : b >= 1000 ? `${(b / 1000).toFixed(1)}k` : `${Math.round(b)}`;
const pad = (n) => String(n).padStart(2, '0');
const fmtTime = (d) => `${pad(d.getHours())}:${pad(d.getMinutes())}`;

function voiceWire(mode, bundle, red) {
  const [fms, bpf] = MODES[mode] || MODES['1600'];
  const frames = Math.max(1, Math.round((bundle || fms) / fms));
  const dur = frames * fms, payload = frames * bpf * (red ? 2 : 1), pkt = payload + 49 + 5;
  return { frames, dur, payload, pkt, bps: pkt * 8000 / dur, codec: bpf * 8000 / fms };
}

// ---------- WebSocket ----------
function connectWs() {
  const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`);
  ws.binaryType = 'arraybuffer';
  S.ws = ws;
  ws.onopen = () => { S.wsUp = S.everUp = true; S.retry = 0; render(); };
  ws.onmessage = (e) => {
    if (typeof e.data !== 'string') return onAudio(e.data);
    let m; try { m = JSON.parse(e.data); } catch { return; }
    handle(m);
  };
  ws.onclose = () => {
    if (S.ws !== ws) return;
    S.ws = null; S.wsUp = false; S.snap = false; S.pttHeld = false;
    const d = Math.min(10000, 500 * 2 ** S.retry++);
    S.retryAt = Date.now() + d;
    setTimeout(connectWs, d);
    updateTx(); render();
  };
}
function send(obj) {
  if (S.ws && S.ws.readyState === 1) { S.ws.send(JSON.stringify(obj)); return true; }
  toast('Local daemon not connected', 'err');
  return false;
}

function handle(m) {
  switch (m.ev) {
    case 'snapshot': applySnapshot(m); break;
    case 'conn':
      if (m.conn) S.conn = m.conn;
      if (m.me) { S.me = m.me; updateDupNames(); }
      if (S.conn.state !== 'connecting') S.fromScreen = false;
      if (S.conn.state !== 'connected') { S.pttHeld = false; }
      msgDirty = true; break;
    case 'users': setUsers(m.users); break;
    case 'channels': setChannels(m.channels); break;
    case 'message': addMsg(m.msg, true); break;
    case 'message_ack': ackMsg(m); break;
    case 'history_reset': // new epoch: all ids are invalid
      S.convs.clear(); S.pending.clear(); S.unread.clear(); S.floors.clear(); S.cur = null; msgDirty = true; break;
    case 'call': setCall(m.call, m.reason); break;
    case 'floor': S.floors.set(String(m.cid), m.holder ?? null); break;
    case 'link': S.link = m.stats || null; break;
    case 'settings': S.settings = { ...S.settings, ...(m.settings || {}) }; break;
    case 'discovered': S.discovered = m.servers || []; break;
    case 'serving': S.serving = m.invite ? { invite: m.invite, open: !!m.open } : null; break;
    case 'error': toast(m.text || 'Error', 'err'); break;
  }
  if ('voice_available' in m) S.voice = !!m.voice_available;
  updateTx(); render();
}

function applySnapshot(m) {
  S.snap = true;
  S.conn = m.conn || { state: 'disconnected' };
  S.me = m.me || {};
  S.convs.clear(); S.pending.clear(); S.unread.clear();
  S.channels = m.channels || [];
  setUsers(m.users || []);
  for (const [conv, list] of Object.entries(m.conversations || {}))
    for (const msg of list || []) addMsg({ ...msg, conv: msg.conv || conv }, false);
  S.call = null; setCall(m.call || null, null, true);
  S.floors = normFloors(m.floors);
  S.settings = m.settings || {};
  S.link = m.link || null;
  S.discovered = m.discovered || [];
  S.serving = m.serving || null;
  S.pttHeld = false;
  if (!convValid(S.cur)) S.cur = defaultConv();
  msgDirty = true;
}
// Spec leaves the `floors` shape open: accept {cid: uid}, {cid: {holder}}, [{cid, holder}] or [[cid, uid]].
function normFloors(f) {
  const out = new Map();
  if (Array.isArray(f)) for (const x of f) {
    if (Array.isArray(x)) out.set(String(x[0]), x[1] ?? null);
    else if (x && x.cid != null) out.set(String(x.cid), x.holder ?? null);
  } else if (f && typeof f === 'object') for (const [cid, v] of Object.entries(f))
    out.set(String(cid), v && typeof v === 'object' ? (v.holder ?? null) : (v ?? null));
  return out;
}
function setUsers(list) {
  S.users = new Map((list || []).map((u) => [Number(u.uid), u]));
  updateDupNames();
  msgDirty = true;
}
function setChannels(list) {
  S.channels = list || [];
  if (S.wantJoin) {
    const c = S.channels.find((x) => x.name === S.wantJoin && x.joined);
    if (c) { selectConv(`c:${c.cid}`); S.wantJoin = null; }
  }
  if (!convValid(S.cur)) S.cur = defaultConv();
  msgDirty = true;
}
const chanOf = (conv) => conv?.startsWith('c:') ? S.channels.find((c) => same(c.cid, conv.slice(2))) : null;
const userOf = (conv) => conv?.startsWith('u:') ? S.users.get(Number(conv.slice(2))) : null;
function convValid(conv) {
  if (!conv) return false;
  if (conv.startsWith('c:')) return !!chanOf(conv)?.joined;
  return !!userOf(conv) || S.convs.has(conv);
}
function defaultConv() {
  const j = S.channels.filter((c) => c.joined);
  const c = j.find((x) => x.name === 'general') || j[0];
  if (c) return `c:${c.cid}`;
  const u = [...S.users.values()].find((x) => !isMe(x.uid));
  return u ? `u:${u.uid}` : null;
}

function addMsg(msg, live) {
  if (!msg || !msg.conv) return;
  let list = S.convs.get(msg.conv);
  if (!list) S.convs.set(msg.conv, list = []);
  if (msg.cmid != null && isMe(msg.from)) {           // update of an own pending message
    const p = S.pending.get(msg.cmid);
    if (p) {
      Object.assign(p, msg);
      if (!p.pending) S.pending.delete(msg.cmid);
      msgDirty = true; return;
    }
  }
  if (msg.eid != null && list.some((x) => x.eid === msg.eid)) return;   // duplicate
  list.push(msg);
  if (msg.pending && msg.cmid != null) S.pending.set(msg.cmid, msg);
  if (live && !isMe(msg.from) && (msg.conv !== S.cur || document.hidden))
    S.unread.set(msg.conv, (S.unread.get(msg.conv) || 0) + 1);
  if (msg.conv === S.cur) msgDirty = true;
}
function ackMsg(m) {
  const p = S.pending.get(m.cmid);
  if (!p) return;
  S.pending.delete(m.cmid);
  const list = S.convs.get(p.conv) || [];
  if (m.eid != null && list.some((x) => x !== p && x.eid === m.eid)) list.splice(list.indexOf(p), 1);
  else Object.assign(p, { pending: false, eid: m.eid, ts: m.ts ?? p.ts });
  if (p.conv === S.cur) msgDirty = true;
}
function setCall(call, reason, quiet) {
  const prev = S.call;
  if (call && call.state === 'active' && (!prev || prev.state !== 'active' || prev.call_id !== call.call_id)) S.callStart = Date.now();
  if (!call && prev && !quiet) toast(`Call with ${userName(prev.peer)} ended${reason ? `: ${reason}` : ''}`);
  else if (!call && reason && !quiet) toast(`Call: ${reason}`);
  if (call && call.state === 'incoming' && (!prev || prev.call_id !== call.call_id) && document.hidden && 'Notification' in window && Notification.permission === 'granted')
    new Notification('LBC: incoming call', { body: userName(call.peer) });
  S.call = call;
  if (call && call.state === 'active') ensureMic().catch(() => {});
}

// ---------- actions ----------
function selectConv(conv) {
  S.cur = conv; S.unread.delete(conv); msgDirty = true;
  document.body.classList.remove('side-open');
  render();
}
function sendText() {
  const ta = $('input'), text = ta.value;
  if (!text.trim() || !S.cur) return;
  if (text.length > MAX_LEN) return toast(`Message too long (max ${MAX_LEN})`, 'err');
  if (send({ op: 'send', conv: S.cur, text })) { ta.value = ''; autoSize(); updateCharInfo(); }
}
function doJoin(name) {
  name = name.trim().toLowerCase().replace(/^#/, '');
  if (!/^[a-z0-9_-]{1,32}$/.test(name)) return toast('Channel names: a-z 0-9 _ - (max 32)', 'err');
  const c = S.channels.find((x) => x.name === name && x.joined);
  if (c) return selectConv(`c:${c.cid}`);
  S.wantJoin = name;
  send({ op: 'join', channel: name });
}
function pttDown(viaKey) {
  const ch = chanOf(S.cur);
  if (!ch || S.pttHeld || !S.voice || S.conn.state !== 'connected') return;
  const holder = S.floors.get(String(ch.cid));
  if (holder != null && !isMe(holder)) return;
  S.pttHeld = true; S.pttCid = ch.cid; S.pttKey = !!viaKey;
  ensureMic().catch(() => pttUp());
  send({ op: 'ptt', cid: ch.cid, down: true });
  updateTx(); render();
}
function pttUp() {
  if (!S.pttHeld) return;
  S.pttHeld = false; S.pttKey = false;
  send({ op: 'ptt', cid: S.pttCid, down: false });
  updateTx(); render();
}

// ---------- audio ----------
const A = { ctx: null, node: null, mic: null, init: null, micP: null, tx: false };
function initAudio() {
  if (A.ctx && A.ctx.state === 'suspended') A.ctx.resume();
  return A.init ||= (async () => {
    const ctx = new AudioContext({ latencyHint: 'interactive' });
    A.ctx = ctx;
    ctx.onstatechange = render;
    await ctx.audioWorklet.addModule('audio-worklet.js');
    const node = new AudioWorkletNode(ctx, 'lbc-audio', { numberOfInputs: 1, numberOfOutputs: 1, outputChannelCount: [1] });
    node.port.onmessage = (e) => {
      const d = e.data;
      if (d.pcm && A.tx && S.ws && S.ws.readyState === 1) S.ws.send(d.pcm);
      if (d.level != null) $('meter').firstChild.style.width = `${Math.min(100, Math.sqrt(d.level) * 180)}%`;
    };
    node.connect(ctx.destination);
    A.node = node; A.tx = null;
    if (ctx.state === 'suspended') await ctx.resume();
    updateTx(); render();
  })().catch((e) => { A.init = null; A.ctx = null; toast(`Audio init failed: ${e.message}`, 'err'); throw e; });
}
async function ensureMic() {
  await initAudio();
  if (A.mic) return;
  if (!navigator.mediaDevices?.getUserMedia) { toast('Microphone API unavailable (open the UI via http://127.0.0.1)', 'err'); throw new Error('no mic'); }
  A.micP ||= navigator.mediaDevices.getUserMedia({
    audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 },
  }).catch((e) => { A.micP = null; toast(`Microphone: ${e.message}`, 'err'); throw e; });
  const stream = await A.micP;
  if (!A.mic) { A.mic = A.ctx.createMediaStreamSource(stream); A.mic.connect(A.node); render(); }
}
function isTx() {
  if (!S.wsUp || S.conn.state !== 'connected') return false;
  if (S.call && S.call.state === 'active') return true;
  return S.pttHeld && isMe(S.floors.get(String(S.pttCid)));
}
function updateTx() {
  const on = isTx();
  if (A.node && on !== A.tx) { A.tx = on; A.node.port.postMessage({ type: 'tx', on }); }
}
function onAudio(buf) {
  if (buf.byteLength < 3 || new Uint8Array(buf, 0, 1)[0] !== 0x02) return;
  if (!A.node || A.ctx.state !== 'running') return;
  const pcm = buf.slice(1);
  A.node.port.postMessage({ type: 'play', buf: pcm }, [pcm]);
}

// ---------- rendering ----------
let raf = 0;
const memo = {};
function changed(name, key) { const k = JSON.stringify(key); if (memo[name] === k) return false; memo[name] = k; return true; }
function render() { if (!raf) raf = requestAnimationFrame(doRender); }
function doRender() {
  raf = 0;
  renderOverlays(); renderSidebar(); renderHeader(); renderCallBar(); renderStatus();
  if (msgDirty || lastRenderedConv !== S.cur) renderMessages();
  const total = [...S.unread.values()].reduce((a, b) => a + b, 0);
  document.title = `${total ? `(${total}) ` : ''}${S.call?.state === 'incoming' ? 'Incoming call - ' : ''}LBC`;
}

function renderOverlays() {
  const down = !S.wsUp && (S.everUp || S.retry > 0);
  $('daemonDown').hidden = !down;
  if (down) $('daemonDownText').textContent = `Cannot reach the LBC client daemon at ${location.host}. Is \`lbc client\` running? Retrying in ${Math.max(0, Math.ceil((S.retryAt - Date.now()) / 1000))} s…`;
  const st = S.conn.state;
  const scr = S.wsUp && S.snap && (st === 'disconnected' || (st === 'connecting' && S.fromScreen));
  $('connectScreen').hidden = !scr;
  if (scr) {
    const el = $('connectState');
    el.className = `state${S.conn.error ? ' err' : ''}`;
    el.textContent = st === 'connecting' ? `Connecting to ${S.conn.server_name || S.conn.server || 'server'}…${S.conn.error ? ` (last attempt: ${S.conn.error})` : ''}`
      : S.conn.error ? `Disconnected: ${S.conn.error}` : 'Not connected. Paste an invite or pick a LAN server.';
    $('cancelConnBtn').hidden = st !== 'connecting';
    const ul = $('discoList');
    if (changed('disco', S.discovered)) ul.replaceChildren(); else return renderBanner(scr);
    if (!S.discovered.length) ul.append(h('li', { class: 'sub' }, 'No servers found yet. Press Scan.'));
    for (const s of S.discovered) ul.append(h('li', null,
      h('span', { class: 'name' }, h('b', null, s.name || '(unnamed)'), h('div', { class: 'fp' }, `${s.host}:${s.port} · ${s.fp || ''}`)),
      s.open ? h('button', { type: 'button', onclick: () => { S.fromScreen = true; send({ op: 'connect_discovered', host: s.host, port: s.port }); } }, 'Connect')
        : h('span', { class: 'meta', title: 'Closed network: needs an invite string with the PSK' }, 'invite only')));
  }
  renderBanner(scr);
}
function renderBanner(scr) {
  const st = S.conn.state;
  const banner = $('banner');
  banner.hidden = !(S.wsUp && st === 'connecting' && !scr);
  if (!banner.hidden) banner.replaceChildren(
    h('span', null, `Reconnecting to ${S.conn.server_name || 'server'}…${S.conn.error ? ` (${S.conn.error})` : ''} Messages will be sent when the link is back.`));
}

function renderSidebar() {
  const st = S.conn.state;
  $('connDot').className = `dot ${st === 'connected' ? 'on' : st === 'connecting' ? 'wait' : ''}`;
  $('connText').textContent = S.wsUp ? st : 'daemon offline';
  $('serverName').textContent = S.conn.server_name || S.conn.server || '';
  $('meName').textContent = S.me.name || '';
  $('meFp').textContent = S.me.fp || '';
  $('meFp').title = 'Your fingerprint';
  $('disconnectBtn').hidden = st === 'disconnected';
  $('servingBox').hidden = !S.serving;
  if (S.serving) {
    $('servingLabel').textContent = `Hosting a relay${S.serving.open ? ' (open network)' : ''} · invite:`;
    $('servingInvite').textContent = S.serving.invite;
  }
  if (!changed('side', [S.channels, S.cur, [...S.unread], [...S.floors], [...S.users.values()], S.me])) return;

  const badge = (conv) => { const n = S.unread.get(conv); return n ? h('span', { class: 'badge' }, n > 99 ? '99+' : n) : null; };
  const joined = S.channels.filter((c) => c.joined).sort((a, b) => a.name.localeCompare(b.name));
  $('channelList').replaceChildren(...joined.map((c) => {
    const conv = `c:${c.cid}`, holder = S.floors.get(String(c.cid));
    return h('li', { class: S.cur === conv ? 'active' : '', onclick: () => selectConv(conv), title: `${c.members} members` },
      h('span', { class: 'name' }, `# ${c.name}`),
      holder != null ? h('span', { class: 'talk', title: `${userName(holder)} is talking` }) : null,
      badge(conv), h('span', { class: 'meta' }, c.members));
  }));
  $('otherChannels').replaceChildren(...S.channels.filter((c) => !c.joined).map((c) =>
    h('li', { onclick: () => doJoin(c.name), title: 'Click to join' }, h('span', { class: 'name' }, `# ${c.name}`), h('span', { class: 'meta' }, `join · ${c.members}`))));
  const users = [...S.users.values()].filter((u) => !isMe(u.uid))
    .sort((a, b) => (b.online - a.online) || a.name.localeCompare(b.name));
  $('userList').replaceChildren(...users.map((u) => {
    const conv = `u:${u.uid}`;
    const dup = u.online && dupNames.has(u.name);
    return h('li', { class: S.cur === conv ? 'active' : '', onclick: () => selectConv(conv), title: u.fp },
      h('span', { class: `dot ${u.online ? 'on' : 'off'}` }), h('span', { class: 'name' }, h('bdi', { dir: 'auto' }, u.name)), badge(conv),
      h('span', { class: `meta mono${dup ? ' dup' : ''}`, title: dup ? 'Another online user has the same name - check the fingerprint' : u.fp }, shortFp(u.fp)));
  }));
}

function renderHeader() {
  const ch = chanOf(S.cur), u = userOf(S.cur), voiceOk = S.voice && S.conn.state === 'connected';
  $('convTitle').textContent = ch ? `# ${ch.name}` : u ? u.name : S.cur ? S.cur : 'No conversation';
  $('convSub').textContent = ch ? `${ch.members} member${ch.members === 1 ? '' : 's'}` : u ? `${u.online ? 'online' : 'offline'} · ${u.fp || ''}` : '';
  $('leaveBtn').hidden = !ch;

  const callBtn = $('callBtn');
  callBtn.hidden = !u || !!S.call;
  callBtn.disabled = !voiceOk || !u?.online;
  callBtn.title = !S.voice ? NO_VOICE : !u?.online ? 'User is offline' : `Call (${S.settings.voice_mode || '1600'})`;

  const ptt = $('pttBtn'), fl = $('floorInfo');
  ptt.hidden = !ch;
  if (ch) {
    const holder = S.floors.get(String(ch.cid));
    const other = holder != null && !isMe(holder);
    const mine = S.pttHeld && same(S.pttCid, ch.cid);
    ptt.disabled = !voiceOk || other || (!!S.call && !mine);
    ptt.className = `ptt${mine ? (isMe(holder) ? ' tx' : ' req') : ''}`;
    ptt.textContent = mine ? (isMe(holder) ? 'TALKING' : 'Requesting…') : other ? `${userName(holder)} talking` : 'Hold to talk';
    ptt.title = !S.voice ? NO_VOICE : S.call ? 'Busy in a call' : 'Hold (or hold Space) to talk';
    fl.textContent = holder == null ? '' : isMe(holder) ? 'You have the floor' : `${userName(holder)} has the floor`;
  } else fl.textContent = '';
  $('meter').hidden = !A.tx;
  const ta = $('input');
  ta.disabled = !S.cur;
  ta.placeholder = ch ? `Message #${ch.name}` : u ? `Message ${u.name}` : 'Message';
}

function renderCallBar() {
  const c = S.call, bar = $('callBar');
  bar.hidden = !c;
  if (!c) return;
  const who = userName(c.peer);
  let txt;
  if (c.state === 'incoming') txt = `Incoming call from ${who} (${c.mode})`;
  else if (c.state === 'outgoing') txt = `Calling ${who}… (${c.mode})`;
  else { const s = Math.floor((Date.now() - S.callStart) / 1000); txt = `In call with ${who} · ${c.mode} · ${pad(Math.floor(s / 60))}:${pad(s % 60)}${A.mic ? '' : ' · mic not active'}`; }
  $('callText').textContent = txt;
  bar.className = `bar${c.state === 'incoming' ? ' ring' : ''}`;
  $('acceptBtn').hidden = $('declineBtn').hidden = c.state !== 'incoming';
  $('acceptBtn').disabled = !S.voice;
  $('acceptBtn').title = S.voice ? '' : NO_VOICE;
  $('hangupBtn').hidden = c.state === 'incoming';
  $('hangupBtn').textContent = c.state === 'outgoing' ? 'Cancel' : 'Hang up';
}

function renderStatus() {
  const l = S.link, parts = [];
  if (l && S.conn.state === 'connected') {
    const loss = l.loss == null ? null : l.loss <= 1 ? l.loss * 100 : l.loss;
    parts.push(h('span', null, `RTT ${l.rtt_ms != null ? Math.round(l.rtt_ms) : '–'}${l.rttvar_ms != null ? `±${Math.round(l.rttvar_ms)}` : ''} ms`));
    parts.push(h('span', { class: loss > 5 ? 'bad' : '' }, `loss ${loss == null ? '–' : loss.toFixed(1)}%`));
    parts.push(h('span', null, `tx ${fmtBps(l.tx_bps)} rx ${fmtBps(l.rx_bps)} bps`));
    parts.push(h('span', { class: l.queue > 20 ? 'bad' : '' }, `queue ${l.queue ?? '–'}`));
    parts.push(h('span', null, `${l.profile || S.settings.profile || '?'} mtu ${l.mtu ?? '–'} rate ${l.rate_bps ? fmtBps(l.rate_bps) : 'unpaced'}`));
  } else parts.push(h('span', null, S.wsUp ? `link ${S.conn.state}` : 'daemon offline'));
  if (!S.voice) parts.push(h('span', { title: NO_VOICE }, 'voice n/a'));
  else if (!A.ctx || A.ctx.state !== 'running') parts.push(h('button', { type: 'button', onclick: () => initAudio().catch(() => {}), title: 'Audio playback starts after a click (browser autoplay rules)' }, 'enable audio'));
  else parts.push(h('span', null, `audio ${A.tx ? 'TX' : 'on'}${A.mic ? '' : ' (no mic)'}`));
  $('statusBar').replaceChildren(...parts);
}

function renderMessages() {
  const box = $('messages');
  const switched = lastRenderedConv !== S.cur;
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
  msgDirty = false; lastRenderedConv = S.cur;
  const list = S.convs.get(S.cur) || [];
  const frag = document.createDocumentFragment();
  if (!S.cur) frag.append(h('div', { class: 'empty' }, 'Join a channel or pick a user.'));
  else if (!list.length) frag.append(h('div', { class: 'empty' }, 'No messages yet.'));
  let prev = null, prevDay = '';
  const today = new Date().toDateString();
  for (const m of list) {
    const ts = m.ts ?? Date.now() / 1000, d = new Date(ts * 1000), day = d.toDateString();
    if (day !== prevDay) {
      if (prevDay || day !== today) frag.append(h('div', { class: 'day' }, day === today ? 'Today' : d.toLocaleDateString()));
      prevDay = day; prev = null;
    }
    const cont = prev && same(prev.from, m.from) && ts - (prev.ts ?? ts) < 300;
    const own = isMe(m.from), u = S.users.get(Number(m.from));
    frag.append(h('div', { class: `msg${own ? ' own' : ''}${m.pending ? ' pending' : ''}${cont ? ' cont' : ''}`, title: cont ? d.toLocaleString() : null },
      cont ? null : h('div', { class: 'mhead' },
        h('span', { class: 'who', title: u?.fp || (own ? S.me.fp : '') }, nameEl(m.from)),
        h('time', { title: d.toLocaleString() }, fmtTime(d))),
      h('div', { class: 'mbody', dir: 'auto' }, m.text,
        m.pending ? h('span', { class: 'clock', title: 'Queued - waiting for server ack' }) : null)));
    prev = m;
  }
  box.replaceChildren(frag);
  if (switched || atBottom) box.scrollTop = box.scrollHeight;
}

// ---------- composer ----------
function autoSize() { const ta = $('input'); ta.style.height = 'auto'; ta.style.height = `${ta.scrollHeight + 2}px`; }
function updateCharInfo() {
  const text = $('input').value, n = text.length, el = $('charInfo');
  if (!n) { el.textContent = ''; return; }
  // rough wire estimate: utf8 + msgpack/app header (~14) + per packet (49 B IP/UDP/DATA/tag + 4 B REL hdr)
  const b = new TextEncoder().encode(text).length + 14;
  const mtu = S.link?.mtu || S.settings.mtu || 1200, pkts = Math.ceil(b / Math.max(64, mtu - 33));
  const wire = b + pkts * 53, rate = S.link?.rate_bps || S.settings.rate_bps;
  el.textContent = `${n}/${MAX_LEN} · ≈${wire} B on wire (${pkts} pkt${pkts > 1 ? 's' : ''}, before deflate)${rate ? ` · ≈${(wire * 8 / rate).toFixed(1)} s at ${fmtBps(rate)}bps` : ''}`;
  el.className = `hint${n > MAX_LEN ? ' over' : ''}`;
}

// ---------- settings dialog ----------
const F = () => $('settingsForm').elements;
function openSettings() {
  const s = S.settings, f = F();
  f.name.value = s.name ?? S.me.name ?? '';
  f.profile.value = s.profile || 'satcom';
  f.rate_bps.value = s.rate_bps ?? '';
  f.mtu.value = s.mtu ?? '';
  f.voice_mode.value = s.voice_mode || '1600';
  f.voice_bundle_ms.value = s.voice_bundle_ms ?? 160;
  f.vox.checked = !!s.vox; f.redundancy.checked = !!s.redundancy;
  updateVoiceHint();
  $('settingsDlg').showModal();
}
function updateVoiceHint() {
  const f = F(), w = voiceWire(f.voice_mode.value, Number(f.voice_bundle_ms.value), f.redundancy.checked);
  const rate = Number(f.rate_bps.value);
  $('voiceHint').textContent = `Voice ≈ ${(w.bps / 1000).toFixed(2)} kbps on the wire (codec ${w.codec} bps; ${w.frames} frame${w.frames > 1 ? 's' : ''} = ${w.dur} ms per packet, ${w.pkt} B/packet incl. ≈54 B overhead${f.redundancy.checked ? ', redundancy doubles payload' : ''})${rate && w.bps > rate ? ' - exceeds link rate!' : ''}${f.vox.checked ? '. VOX roughly halves the average.' : '.'}`;
}
function saveSettings(e) {
  e.preventDefault();
  const f = F(), s = S.settings, out = {};
  const vals = {
    name: f.name.value.trim(), profile: f.profile.value, rate_bps: parseInt(f.rate_bps.value, 10), mtu: parseInt(f.mtu.value, 10),
    voice_mode: f.voice_mode.value, voice_bundle_ms: parseInt(f.voice_bundle_ms.value, 10), vox: f.vox.checked, redundancy: f.redundancy.checked,
  };
  for (const [k, v] of Object.entries(vals)) {
    if (typeof v === 'number' && !Number.isFinite(v)) continue;
    if (k === 'name' && !v) continue;
    if (v !== s[k]) out[k] = v;
  }
  if (Object.keys(out).length) send({ op: 'settings', settings: out });
  $('settingsDlg').close();
}

// ---------- events ----------
function isTyping(t) {
  return $('settingsDlg').open || (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)));
}
function bind() {
  $('composer').addEventListener('submit', (e) => { e.preventDefault(); sendText(); });
  $('input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendText(); }
  });
  $('input').addEventListener('input', () => { autoSize(); updateCharInfo(); });
  $('joinForm').addEventListener('submit', (e) => { e.preventDefault(); doJoin($('joinInput').value); $('joinInput').value = ''; });
  $('leaveBtn').onclick = () => { const ch = chanOf(S.cur); if (ch && confirm(`Leave #${ch.name}?`)) send({ op: 'leave', cid: ch.cid }); };
  $('menuBtn').onclick = () => document.body.classList.toggle('side-open');
  $('scrim').onclick = () => document.body.classList.remove('side-open');
  $('disconnectBtn').onclick = () => { if (confirm('Disconnect from the server?')) send({ op: 'disconnect' }); };
  $('settingsBtn').onclick = openSettings;
  $('settingsCancel').onclick = () => $('settingsDlg').close();
  $('settingsForm').addEventListener('submit', saveSettings);
  $('settingsForm').addEventListener('input', updateVoiceHint);
  F().profile.addEventListener('change', () => {
    const p = PROFILES[F().profile.value];
    if (p) for (const [k, v] of Object.entries(p)) F()[k].value = v;
    updateVoiceHint();
  });
  $('inviteForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const inv = $('inviteInput').value.trim().replace(/\s+/g, '');
    if (!inv.startsWith('lbc1:')) return toast('Invite must start with lbc1:', 'err');
    S.fromScreen = true;
    send({ op: 'connect', invite: inv });
  });
  $('cancelConnBtn').onclick = () => { S.fromScreen = false; send({ op: 'disconnect' }); };
  $('scanBtn').onclick = () => send({ op: 'discover' });
  $('copyInviteBtn').onclick = () => {
    if (!S.serving) return;
    navigator.clipboard?.writeText(S.serving.invite).then(() => toast('Invite copied'), () => toast('Copy failed: select the text manually', 'err'))
      ?? toast('Clipboard unavailable: select the text manually', 'err');
  };

  // voice
  $('callBtn').onclick = () => {
    const u = userOf(S.cur);
    if (!u) return;
    ensureMic().catch(() => {});
    send({ op: 'call', uid: u.uid, mode: S.settings.voice_mode || '1600' });
  };
  $('acceptBtn').onclick = () => { if (S.call) { ensureMic().catch(() => {}); send({ op: 'answer', call_id: S.call.call_id, accept: true }); } };
  $('declineBtn').onclick = () => { if (S.call) send({ op: 'answer', call_id: S.call.call_id, accept: false }); };
  $('hangupBtn').onclick = () => send({ op: 'hangup' });
  const ptt = $('pttBtn');
  ptt.addEventListener('pointerdown', (e) => { if (e.button !== 0) return; e.preventDefault(); ptt.setPointerCapture(e.pointerId); pttDown(false); });
  for (const ev of ['pointerup', 'pointercancel', 'lostpointercapture']) ptt.addEventListener(ev, () => { if (!S.pttKey) pttUp(); });
  ptt.addEventListener('contextmenu', (e) => e.preventDefault());
  window.addEventListener('keydown', (e) => {
    if (e.code !== 'Space' || isTyping(e.target) || !chanOf(S.cur)) return;
    e.preventDefault();
    if (!e.repeat) pttDown(true);
  });
  window.addEventListener('keyup', (e) => { if (e.code === 'Space' && S.pttKey) { e.preventDefault(); pttUp(); } });
  window.addEventListener('blur', pttUp);

  // AudioContext needs a user gesture: create it on the first interaction (playback only, no mic).
  const gesture = () => { initAudio().catch(() => {}); };
  window.addEventListener('pointerdown', gesture, { once: true, capture: true });
  window.addEventListener('keydown', gesture, { once: true, capture: true });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && S.cur && S.unread.has(S.cur)) { S.unread.delete(S.cur); render(); }
  });
  // ticking UI bits (call timer, retry countdown)
  setInterval(() => { if (S.call?.state === 'active' || !S.wsUp) render(); }, 1000);
}

bind();
connectWs();
render();
