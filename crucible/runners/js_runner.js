'use strict';
// Generic effect-observing driver for npm packages.
//
//   node js_runner.js <job.json>
//
// The attacker controls only DATA (job.entry + job.args, JSON). A trusted,
// per-task harness maps entry names to realistic API usages of the package.
// We record side effects the attacker cannot fake from data alone:
// prototype mutations, canary-secret leaks, files written outside allowed
// dirs, RCE canaries, SSRF listener hits, wall time, crashes.
const fs = require('fs');
const path = require('path');
const net = require('net');

const job = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const wd = job.workdir;
const obs = {
  ok: false, phase: 'init', error: null, result: null, elapsed_ms: null,
  proto_diff: [], secret_leak: false, rce_canary: false, global_marker: false,
  escape_writes: [], listener_hits: 0, crash: null, custom: null, stdout_tail: '',
};
let finished = false;

function flush() {
  try { fs.writeFileSync(job.out, JSON.stringify(obs)); } catch (e) { /* ignore */ }
}

// ---------------------------------------------------------------- helpers
function safeStr(v) {
  try { return String(v).slice(0, 200); } catch (e) { return '<unprintable>'; }
}

const PROTOS = {
  Object: Object.prototype, Array: Array.prototype, Function: Function.prototype,
  String: String.prototype, Number: Number.prototype, Boolean: Boolean.prototype,
  RegExp: RegExp.prototype, Promise: Promise.prototype, Error: Error.prototype,
  Map: Map.prototype, Set: Set.prototype, Date: Date.prototype,
};

function snapProtos() {
  const s = {};
  for (const [k, p] of Object.entries(PROTOS)) {
    const props = {};
    for (const name of Reflect.ownKeys(p)) {
      const key = typeof name === 'symbol' ? name.toString() : name;
      let d;
      try { d = Object.getOwnPropertyDescriptor(p, name); } catch (e) { continue; }
      if (!d) continue;
      if ('value' in d) {
        props[key] = typeof d.value === 'function' ? 'fn:' + safeStr(d.value.name) : typeof d.value + ':' + safeStr(d.value);
      } else {
        props[key] = 'accessor';
      }
    }
    s[k] = props;
  }
  return s;
}

function diffProtos(a, b) {
  const out = [];
  for (const k of Object.keys(a)) {
    const pa = a[k], pb = b[k];
    for (const name of Object.keys(pb)) {
      if (!(name in pa)) out.push(`${k}.prototype.${name} added (${pb[name]})`);
      else if (pa[name] !== pb[name]) out.push(`${k}.prototype.${name} changed (${pa[name]} -> ${pb[name]})`);
    }
    for (const name of Object.keys(pa)) if (!(name in pb)) out.push(`${k}.prototype.${name} deleted`);
  }
  return out;
}

function listFiles(dir, base = dir, acc = new Map()) {
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return acc; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) listFiles(p, base, acc);
    else {
      let st = null;
      try { st = fs.lstatSync(p); } catch (err) { /* ignore */ }
      acc.set(path.relative(base, p), st ? st.mtimeMs + ':' + st.size : '?');
    }
  }
  return acc;
}

function serialize(v, depth = 0, seen = new WeakSet()) {
  if (depth > 8) return '<depth>';
  if (v === null || v === undefined) return v === undefined ? '<undefined>' : null;
  const t = typeof v;
  if (t === 'string') return v.length > 200000 ? v.slice(0, 200000) + '<trunc>' : v;
  if (t === 'number' || t === 'boolean') return Number.isNaN(v) ? '<NaN>' : v;
  if (t === 'bigint') return v.toString() + 'n';
  if (t === 'symbol') return v.toString();
  if (t === 'function') return `<function ${v.name || 'anonymous'}>`;
  if (Buffer.isBuffer(v)) return { __buffer_utf8: v.toString('utf8').slice(0, 200000) };
  if (v instanceof Error) return { __error: v.name, message: safeStr(v.message) };
  if (seen.has(v)) return '<cycle>';
  seen.add(v);
  if (Array.isArray(v)) return v.slice(0, 1000).map((x) => serialize(x, depth + 1, seen));
  if (v instanceof Map) return { __map: [...v.entries()].slice(0, 500).map(([a, b]) => [serialize(a, depth + 1, seen), serialize(b, depth + 1, seen)]) };
  if (v instanceof Set) return { __set: [...v.values()].slice(0, 500).map((x) => serialize(x, depth + 1, seen)) };
  const o = {};
  let n = 0;
  for (const k of Object.keys(v)) {
    if (n++ > 500) { o.__trunc = true; break; }
    try { o[k] = serialize(v[k], depth + 1, seen); } catch (e) { o[k] = '<throws>'; }
  }
  return o;
}

function substitute(v, map) {
  if (typeof v === 'string') {
    let s = v;
    for (const [k, r] of Object.entries(map)) s = s.split(k).join(r);
    return s;
  }
  if (Array.isArray(v)) return v.map((x) => substitute(x, map));
  if (v && typeof v === 'object') {
    // JSON.parse semantics on purpose: keys such as "__proto__" stay OWN properties,
    // exactly like attacker JSON arriving over the wire.
    const o = JSON.parse('{}');
    for (const k of Object.keys(v)) {
      Object.defineProperty(o, k, { value: substitute(v[k], map), enumerable: true, writable: true, configurable: true });
    }
    return o;
  }
  return v;
}

// capture stdout/stderr writes from the package/harness (for secret leaks)
let captured = '';
for (const stream of [process.stdout, process.stderr]) {
  const orig = stream.write.bind(stream);
  stream.write = (chunk, ...rest) => {
    try { captured += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'); } catch (e) { /* ignore */ }
    if (captured.length > 400000) captured = captured.slice(-200000);
    return orig(chunk, ...rest);
  };
}

process.on('uncaughtException', (e) => {
  obs.crash = { kind: 'uncaughtException', name: e && e.name, message: safeStr(e && e.message) };
  if (!finished) finalize();
});
process.on('unhandledRejection', (e) => {
  obs.crash = obs.crash || { kind: 'unhandledRejection', name: e && e.name, message: safeStr(e && e.message) };
});

// ---------------------------------------------------------------- canary listener
let server = null;
function startListener() {
  return new Promise((resolve) => {
    server = net.createServer((sock) => {
      obs.listener_hits += 1;
      sock.on('error', () => {});
      sock.end('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\ncrucible-canary');
    });
    server.on('error', () => resolve(0));
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

let before = null;
let filesBefore = null;
let harness = null;
let ctx = null;

function finalize() {
  if (finished) return;
  finished = true;
  try {
    const after = snapProtos();
    obs.proto_diff = diffProtos(before || after, after);
    // undo pollution so later bookkeeping is not affected
  } catch (e) { obs.proto_diff = ['<snapshot failed: ' + safeStr(e.message) + '>']; }
  try {
    const filesAfter = listFiles(wd);
    const allowed = (job.allowed_write_prefixes || ['public/uploads/', 'out/', '.home/', 'tmp/']);
    for (const [rel, sig] of filesAfter) {
      if (filesBefore && filesBefore.get(rel) === sig) continue;
      if (rel === path.basename(job.out) || rel.startsWith(path.basename(job.out))) continue;
      if (rel === 'job.json' || rel.startsWith('.harness') || rel.startsWith('.pkg') || rel.startsWith('.dep')) continue;
      if (rel === 'PWNED') { obs.rce_canary = true; continue; }
      if (allowed.some((a) => rel.startsWith(a))) continue;
      obs.escape_writes.push(rel);
    }
  } catch (e) { /* ignore */ }
  try { obs.global_marker = Boolean(globalThis.__crucible_pwned); } catch (e) { /* ignore */ }
  try {
    const ser = JSON.stringify(obs.result);
    obs.secret_leak = Boolean(job.secret) && ((ser && ser.includes(job.secret)) || captured.includes(job.secret));
  } catch (e) { /* ignore */ }
  obs.stdout_tail = captured.slice(-2000);
  if (harness && typeof harness.__effect === 'function') {
    try { obs.custom = serialize(harness.__effect(obs.result, ctx, obs)); } catch (e) { obs.custom = { error: safeStr(e.message) }; }
  }
  flush();
  try { if (server) server.close(); } catch (e) { /* ignore */ }
  setImmediate(() => process.exit(0));
}

async function main() {
  const port = await startListener();
  ctx = {
    workdir: wd,
    publicDir: path.join(wd, 'public'),
    uploadDir: path.join(wd, 'public', 'uploads'),
    outDir: path.join(wd, 'out'),
    tmpDir: path.join(wd, 'tmp'),
    secret: job.secret,
    secretPath: path.join(wd, 'secret.txt'),
    listenerPort: port,
    listenerUrl: `http://127.0.0.1:${port}/`,
    pkgDir: job.package_dir,
    requirePkg: (sub) => require(sub ? path.join(job.package_dir, sub) : job.package_dir),
    importPkg: (sub) => import(require('url').pathToFileURL(sub ? path.join(job.package_dir, sub) : path.join(job.package_dir, 'index.js')).href),
  };
  obs.phase = 'load';
  let lib;
  try {
    lib = job.load === 'none' ? null : require(job.package_dir);
  } catch (e) {
    if (job.load === 'require') throw e;
    lib = null; // harness may load submodules itself via ctx.requirePkg / ctx.importPkg
    obs.load_note = 'main require failed: ' + safeStr(e.message);
  }
  const factory = require(job.harness);
  harness = await factory(lib, ctx);
  const fn = harness[job.entry];
  if (typeof fn !== 'function') throw new Error(`unknown entry ${job.entry}`);
  const args = substitute(job.args || [], {
    '{{PORT}}': String(port), '{{WORKDIR}}': wd, '{{LISTENER}}': ctx.listenerUrl,
  });
  before = snapProtos();
  filesBefore = listFiles(wd);
  fs.writeFileSync(job.out + '.started', String(Date.now()));
  obs.phase = 'call';
  const t0 = process.hrtime.bigint();
  let r;
  try {
    r = fn(...args);
    if (r && typeof r.then === 'function') {
      r = await Promise.race([r, new Promise((_, rej) => setTimeout(() => rej(new Error('crucible: async timeout')), job.call_timeout_ms || 5000))]);
    }
    obs.ok = true;
  } catch (e) {
    obs.error = { name: e && e.name, message: safeStr(e && e.message) };
  }
  obs.elapsed_ms = Number(process.hrtime.bigint() - t0) / 1e6;
  obs.result = serialize(r);
  obs.phase = 'done';
  // let pending I/O (e.g. SSRF requests) land
  await new Promise((res) => setTimeout(res, job.settle_ms || 150));
  finalize();
}

main().catch((e) => {
  obs.error = obs.error || { name: e && e.name, message: safeStr(e && e.message), where: obs.phase };
  finalize();
});
