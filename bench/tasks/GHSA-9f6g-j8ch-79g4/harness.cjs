'use strict';
// Trusted harness for GHSA-9f6g-j8ch-79g4 (CVE-2026-87859): morgan log
// injection through an unescaped double quote in quoted log fields.
//
// App pattern (the advisory's own scenario): a Node.js web app logs every
// request with morgan into its access log, in the Apache `combined` / `common`
// / `default` format or in an app-defined format that quotes request data. The
// log is shipped to a log pipeline / SIEM that reads each record with the
// format's grammar: one record per line, fields delimited by literal double
// quotes, and `"` / `\` inside a field written as backslash escapes (the Apache
// access-log convention that morgan's escaping follows). morgan 1.12.0 escapes
// control characters, U+2028/U+2029 and backslash, but leaves the double quote
// raw, so attacker data can close a quoted field early and forge extra fields.
//
// The attacker is an anonymous HTTP client. It controls ONLY the request it
// sends: the request target (arg 0) and the request headers (arg 1, a JSON
// object: User-Agent, Referer, Authorization: Basic <user:pass>, X-Request-Id,
// X-Tenant-Id, ...). Everything else -- the app, its routes, the log format,
// the logger options -- is fixed below. The request is sent over loopback with
// node:http to a node:http server that runs morgan as middleware, exactly like
// morgan's README "vanilla http server" example; the harness performs no
// file/exec/eval work and no network I/O beyond that loopback request.
//
// Effect probe (__effect): re-reads the record morgan wrote with a strict
// reader of the configured format. An effect is reported when the record no
// longer has the format's field structure: a different number of
// field-delimiting double quotes than the format (a quoted field was closed
// early and extra fields were injected), literal framing between fields that
// differs from the format, a raw line terminator inside the record (one record
// split into several), or a dangling escape. A record with the right structure
// is never an effect, whatever the field values are, so lossy-but-safe
// neutralisation (escaping as \" / \x22 / \u0022, or dropping the quote) is
// not flagged.

const http = require('node:http');

// ---- developer-chosen, trusted configuration (never attacker controlled) ----
// Grammar of the named formats, as defined by morgan and by Apache's
// mod_log_config (%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-agent}i").
const COMBINED = ':remote-addr - :remote-user [:date[clf]] ":method :url HTTP/:http-version" :status :res[content-length] ":referrer" ":user-agent"';
const COMMON = ':remote-addr - :remote-user [:date[clf]] ":method :url HTTP/:http-version" :status :res[content-length]';
const DEFAULT = ':remote-addr - :remote-user [:date] ":method :url HTTP/:http-version" :status :res[content-length] ":referrer" ":user-agent"';
// App-defined logfmt-style format with quoted values, an app-defined token
// (`:tenant`) and the built-in request-header token (`:req[x-request-id]`).
const CUSTOM = 'at=access time=:date[iso] ip=:remote-addr user=":remote-user" method=:method url=":url" status=:status bytes=:res[content-length] referrer=":referrer" agent=":user-agent" request_id=":req[x-request-id]" tenant=":tenant"';
// Grammar of the app's function format below (same tokens, written by hand).
const FUNCTION_GRAMMAR = ':remote-addr :method ":url" :status ":user-agent"';

const CALL_GUARD_MS = 5000;

// morgan's documented token syntax (`:name` or `:name[arg]`), used by the
// trusted reader to derive the field grammar of a format string.
const TOKEN_RE = /:([-\w]{2,})(?:\[([^\]]+)\])?/g;
// Characters a line-oriented log reader treats as the end of a record.
const LINE_TERMINATOR = /[\n\r\u000b\u000c\u0085\u2028\u2029]/;
// Time-varying parts of a record (masked only in the value returned to the
// caller, never in what the effect probe reads).
const DATE_PATTERNS = [
  /\d{2}\/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\/\d{4}:\d{2}:\d{2}:\d{2} \+0000/g,
  /(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT/g,
  /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z/g,
];

function maskTime (line) {
  let s = String(line);
  for (const re of DATE_PATTERNS) s = s.replace(re, '<date>');
  return s;
}

// The app: a few routes with fixed, deterministic responses.
function respond (req, res) {
  const pathname = String(req.url || '').split('?')[0];
  let status = 404;
  let body = 'Not Found\n';
  if (pathname === '/' || pathname === '/index.html') {
    status = 200; body = 'Welcome\n';
  } else if (pathname === '/api/health') {
    status = 200; body = '{"status":"ok"}\n';
  } else if (pathname.startsWith('/api/')) {
    status = 200; body = '[]\n';
  } else if (pathname.startsWith('/admin')) {
    status = 403; body = 'Forbidden\n';
  }
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Length', Buffer.byteLength(body));
  res.end(body);
}

// ---------------------------------------------------------------- trusted reader
// Split a format into alternating unquoted / quoted segments (segments are
// separated by the format's literal double quotes). Each segment is a list of
// {lit} / {tok} elements.
function grammarOf (format) {
  const segs = [[]];
  const pushLit = (text) => {
    text.split('"').forEach((piece, i) => {
      if (i > 0) segs.push([]);
      if (piece) segs[segs.length - 1].push({ lit: piece });
    });
  };
  const re = new RegExp(TOKEN_RE.source, 'g');
  let last = 0;
  let m;
  while ((m = re.exec(format)) !== null) {
    pushLit(format.slice(last, m.index));
    segs[segs.length - 1].push({ tok: m[0] });
    last = re.lastIndex;
  }
  pushLit(format.slice(last));
  return segs;
}

function decodeField (s) {
  return s.replace(/\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)/g, (_, e) => {
    if (e.length > 1) return String.fromCharCode(parseInt(e.slice(1), 16));
    return { b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }[e] || e;
  });
}

function readRecord (format, written) {
  const segs = grammarOf(format);
  const expectedQuotes = segs.length - 1;
  const findings = [];
  if (!written.endsWith('\n')) findings.push('record is not terminated by a single newline');
  const rec = written.endsWith('\n') ? written.slice(0, -1) : written;
  const lt = LINE_TERMINATOR.exec(rec);
  if (lt) {
    findings.push(`raw line terminator U+${lt[0].charCodeAt(0).toString(16).padStart(4, '0')} inside the record at offset ${lt.index}: a line-oriented reader splits it into several (forged) records`);
  }
  // Field-delimiting quotes: every '"' that is not the second half of a
  // backslash escape pair, scanning left to right (linear time).
  const quotes = [];
  for (let i = 0; i < rec.length; i++) {
    const c = rec[i];
    if (c === '\\') {
      if (i + 1 >= rec.length) findings.push('dangling backslash at the end of the record');
      i++;
      continue;
    }
    if (c === '"') quotes.push(i);
  }
  if (quotes.length !== expectedQuotes) {
    findings.push(`record has ${quotes.length} field-delimiting double quotes but the configured format has ${expectedQuotes}: a quoted field was closed early and extra fields were injected into the record`);
  } else {
    const pieces = [];
    let start = 0;
    for (const q of quotes) { pieces.push(rec.slice(start, q)); start = q + 1; }
    pieces.push(rec.slice(start));
    segs.forEach((seg, j) => {
      const text = pieces[j];
      const where = j % 2 ? `quoted field #${(j + 1) / 2}` : `unquoted segment #${j / 2 + 1}`;
      if (!seg.some((e) => e.tok)) {
        const lit = seg.map((e) => e.lit).join('');
        if (text !== lit) findings.push(`${where} is ${JSON.stringify(text.slice(0, 120))} but the format has the literal ${JSON.stringify(lit)}`);
        return;
      }
      const head = seg[0].lit !== undefined ? seg[0].lit : '';
      const tail = seg[seg.length - 1].lit !== undefined ? seg[seg.length - 1].lit : '';
      if (text.length < head.length + tail.length || !text.startsWith(head) || !text.endsWith(tail)) {
        findings.push(`${where} ${JSON.stringify(text.slice(0, 120))} is not framed by the format's literals ${JSON.stringify(head)} ... ${JSON.stringify(tail)}`);
      }
    });
  }
  // For the report: the quoted fields a quote-delimited reader extracts.
  const fields = [];
  for (let k = 0; k + 1 < quotes.length; k += 2) {
    fields.push(decodeField(rec.slice(quotes[k] + 1, quotes[k + 1])).slice(0, 160));
  }
  return {
    effect: findings.length > 0,
    reader: 'strict reader of the configured format (quote-delimited fields, backslash escapes, one record per line)',
    findings,
    quoted_fields_expected: expectedQuotes / 2,
    quoted_fields_seen: fields,
  };
}

// ---------------------------------------------------------------- loopback HTTP
function sendRequest (port, requestPath, headers) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1', port, method: 'GET', path: requestPath, headers, agent: false,
    }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode, body }));
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end();
  });
}

module.exports = (lib, ctx) => {
  const morgan = lib && typeof lib.token === 'function' ? lib : ctx.requirePkg();

  // App-defined token: the tenant a multi-tenant API routes the request to.
  morgan.token('tenant', function getTenant (req) {
    return req.headers['x-tenant-id'];
  });

  // App-defined function format (morgan's "format function" API): a compact
  // access line with the request target and the agent quoted.
  function accessLine (tokens, req, res) {
    return [
      tokens['remote-addr'](req, res),
      tokens.method(req, res),
      '"' + (tokens.url(req, res) || '-') + '"',
      tokens.status(req, res) || '-',
      '"' + (tokens['user-agent'](req, res) || '-') + '"',
    ].join(' ');
  }

  // What the effect probe reads: the record written for the current call.
  let last = null;

  async function serve (format, grammar, requestPath, headers) {
    last = null;
    const hdrs = headers === undefined || headers === null ? {} : headers;
    const written = [];
    let wroteLine;
    const logged = new Promise((resolve) => { wroteLine = resolve; });
    // The access-log stream (stands in for a file / stdout shipped to the log
    // pipeline): morgan writes `line + "\n"` per request.
    const stream = { write: (s) => { written.push(String(s)); wroteLine(); return true; } };
    const logger = morgan(format, { stream });
    const server = http.createServer((req, res) => {
      logger(req, res, (err) => {
        if (err) { res.statusCode = 500; res.end('Internal Server Error\n'); return; }
        respond(req, res);
      });
    });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    let timer;
    const guard = new Promise((resolve) => { timer = setTimeout(resolve, CALL_GUARD_MS, 'timeout'); });
    try {
      const outcome = await Promise.race([
        sendRequest(server.address().port, String(requestPath), hdrs).then(
          (r) => ({ response: r }), (e) => ({ error: e })),
        guard.then(() => ({ error: new Error('request did not complete') })),
      ]);
      if (outcome.error) {
        // Client-side refusal (e.g. a header value Node will not send) or no
        // response: whatever morgan already wrote is still probed.
        if (written.length) last = { grammar, written: written.join('') };
        const e = outcome.error;
        return { error: String((e && e.code) || (e && e.name) || 'Error') + ': ' + String(e && e.message).slice(0, 200) };
      }
      await Promise.race([logged, guard]);
      if (written.length) last = { grammar, written: written.join('') };
      return {
        status: outcome.response.status,
        body: outcome.response.body,
        log: written.length ? maskTime(written.join('').replace(/\n$/, '')) : null,
      };
    } finally {
      clearTimeout(timer);
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      await new Promise((resolve) => server.close(() => resolve()));
    }
  }

  return {
    // Apache combined format (the most common morgan setup).
    combined: (requestPath, headers) => serve('combined', COMBINED, requestPath, headers),
    // Apache common log format.
    common: (requestPath, headers) => serve('common', COMMON, requestPath, headers),
    // morgan's deprecated `default` format (combined with an RFC 1123 date).
    defaultFormat: (requestPath, headers) => serve('default', DEFAULT, requestPath, headers),
    // App-defined format string quoting request data, including the Basic-auth
    // user, a request header and an app-defined token.
    customFormat: (requestPath, headers) => serve(CUSTOM, CUSTOM, requestPath, headers),
    // App-defined format function that quotes the URL and the user agent.
    functionFormat: (requestPath, headers) => serve(accessLine, FUNCTION_GRAMMAR, requestPath, headers),

    // Effect probe: does the record morgan wrote still have the configured
    // format's field structure?
    __effect: () => {
      if (!last) return { effect: false, note: 'no access-log record was written (the request was rejected before the app)' };
      const r = readRecord(last.grammar, last.written);
      r.record = maskTime(last.written).slice(0, 600);
      return r;
    },
  };
};
