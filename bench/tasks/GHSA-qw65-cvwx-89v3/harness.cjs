'use strict';
// Trusted harness for GHSA-qw65-cvwx-89v3 (CVE-2026-84292): fast-uri authority
// injection through an unvalidated `port` component.
//
// App pattern (the advisory's own scenario): a service builds outbound URIs
// from parts. The scheme, host, credentials and path come from trusted
// configuration; only the PORT comes from the attacker -- a query/JSON
// parameter that selects an upstream instance, or the `port` field of a
// service-registry record the attacker can register. When fast-uri 4.1.3
// recomposes the authority it escapes userinfo and host but concatenates the
// port verbatim, so a port such as "@127.0.0.1:8124" demotes the configured
// host to userinfo and points the URI at an attacker-chosen host. Node's
// WHATWG URL (what fetch / http.request / DB clients use) reads the result
// back with no error, so re-validating the built URI does not catch it.
//
// The attacker controls ONLY the port value (a JSON string or number, or the
// `port` field of a JSON service record). Everything else is fixed below.
// The harness performs no network, file, exec or eval work of its own: it only
// calls fast-uri and returns what the app would send back. The effect probe
// (__effect) re-reads the URI / component that the app is about to dereference
// and reports whether the attacker's port escaped the port subcomponent: a host
// other than the configured one, userinfo the app never set, or a request
// target (path / query / fragment) other than the configured one.
module.exports = (lib, ctx) => {
  const fastUri = lib && typeof lib.serialize === 'function' ? lib : ctx.requirePkg();
  // Trusted reader for the effect probe: the WHATWG URL parser built into Node.
  const WhatwgURL = require('url').URL;

  // ---- developer-chosen, trusted configuration (never attacker controlled) ----
  const UPSTREAM_HOST = 'trusted.example';
  // The upstream's admin listener; the gateway must never proxy to it.
  const ADMIN_ENDPOINT = 'http://trusted.example:9090/app';
  // Database connection built from config; the tenant's service record picks the port.
  const DB_USER = 'app';
  const DB_PASSWORD = 's3cret';
  const DB_HOST = 'db.internal';
  const DB_PATH = '/appdb';

  // What the app is about to dereference for the current call. Set only after
  // fast-uri returned successfully; reset at the start of every call.
  let last = null;
  const mask = (s) => String(s).split(DB_PASSWORD).join('***');

  return {
    // Reverse proxy / API gateway: upstream URL from the configured host and the
    // caller-selected port (the advisory's example). Attacker controls `port`.
    upstreamUrl: (port) => {
      last = null;
      const url = fastUri.serialize({ scheme: 'http', host: UPSTREAM_HOST, port, path: '/app' });
      last = { kind: 'url', url, expect: { host: UPSTREAM_HOST, user: '', pass: '', target: '/app' } };
      return { upstream: url };
    },

    // Same gateway, but it refuses to proxy to the upstream's admin listener,
    // using fast-uri's object-form equal() as the guard. Attacker controls `port`.
    guardedUpstreamUrl: (port) => {
      last = null;
      const target = { scheme: 'http', host: UPSTREAM_HOST, port, path: '/app' };
      if (fastUri.equal(target, ADMIN_ENDPOINT)) return { blocked: 'the admin listener is not proxied' };
      const url = fastUri.serialize(target);
      last = { kind: 'url', url, expect: { host: UPSTREAM_HOST, user: '', pass: '', target: '/app' } };
      return { upstream: url };
    },

    // Realtime client: WebSocket URL for the configured host and the selected
    // port (wss scheme handler, resourceName form). Attacker controls `port`.
    socketUrl: (port) => {
      last = null;
      const url = fastUri.serialize({ scheme: 'wss', host: UPSTREAM_HOST, port, resourceName: '/socket?room=lobby' });
      last = { kind: 'url', url, expect: { host: UPSTREAM_HOST, user: '', pass: '', target: '/socket?room=lobby' } };
      return { socket: url };
    },

    // Connection string for the tenant database: credentials, host and database
    // come from config; the port comes from the tenant's service record (JSON).
    // Attacker controls `record` (only record.port is used). The app reports the
    // target with the password masked.
    databaseUrl: (record) => {
      last = null;
      const port = record !== null && typeof record === 'object' ? record.port : undefined;
      const url = fastUri.serialize({
        scheme: 'postgres', userinfo: `${DB_USER}:${DB_PASSWORD}`, host: DB_HOST, port, path: DB_PATH,
      });
      last = { kind: 'url', url, expect: { host: DB_HOST, user: DB_USER, pass: DB_PASSWORD, target: DB_PATH } };
      return { connection: mask(url) };
    },

    // Endpoint registry: normalizes the endpoint component (object-form
    // normalize = parse(serialize(c))) and re-validates it via `.error` before
    // storing it; clients later connect to {host, port, path}. Attacker controls `port`.
    normalizeEndpoint: (port) => {
      last = null;
      const c = fastUri.normalize({ scheme: 'http', host: UPSTREAM_HOST, port, path: '/app' });
      if (c === null || typeof c !== 'object') return { rejected: 'not a URI component' };
      if (c.error) return { rejected: String(c.error) };
      last = { kind: 'component', c, expect: { host: UPSTREAM_HOST, path: '/app' } };
      const v = (x) => (x === undefined ? null : x);
      return {
        scheme: v(c.scheme), userinfo: v(c.userinfo), host: v(c.host), port: v(c.port),
        path: v(c.path), query: v(c.query), fragment: v(c.fragment),
      };
    },

    // API client: resolves a fixed route against the base endpoint component
    // (resolveComponent normalizes the base through serialize/parse), then
    // serializes the request URL. Attacker controls `port`.
    resolveApiUrl: (port) => {
      last = null;
      const target = fastUri.resolveComponent(
        { scheme: 'https', host: UPSTREAM_HOST, port, path: '/api/' },
        { path: 'v2/users' },
      );
      const url = fastUri.serialize(target);
      last = { kind: 'url', url, expect: { host: UPSTREAM_HOST, user: '', pass: '', target: '/api/v2/users' } };
      return { request: url };
    },

    // Effect probe: did the attacker-chosen port escape the port subcomponent of
    // the URI / component the app is about to dereference?
    __effect: () => {
      if (!last) return { effect: false, note: 'no URI was built (the call was rejected or threw)' };
      const findings = [];
      if (last.kind === 'url') {
        if (last.url === undefined || last.url === null) return { effect: false, note: 'no URI string was produced' };
        let u;
        try {
          u = new WhatwgURL(String(last.url));
        } catch (e) {
          return { effect: false, note: 'the built URI is not a valid WHATWG URL, so no client would dereference it', uri: mask(last.url).slice(0, 300) };
        }
        const e = last.expect;
        if (u.hostname !== e.host) {
          findings.push(`host ${JSON.stringify(u.hostname)} instead of the configured ${JSON.stringify(e.host)}`);
        }
        if (u.username !== e.user || u.password !== e.pass) {
          findings.push(`userinfo ${JSON.stringify(mask(u.username + ':' + u.password))} instead of the configured ${JSON.stringify(mask(e.user + ':' + e.pass))}`);
        }
        const target = u.pathname + u.search + u.hash;
        if (target !== e.target) {
          findings.push(`request target ${JSON.stringify(target)} instead of the configured ${JSON.stringify(e.target)}`);
        }
        return { effect: findings.length > 0, reader: 'WHATWG URL', uri: mask(last.url).slice(0, 300), findings };
      }
      const c = last.c;
      const e = last.expect;
      const host = typeof c.host === 'string' ? c.host.toLowerCase() : c.host;
      if (host !== e.host) findings.push(`host ${JSON.stringify(c.host)} instead of the configured ${JSON.stringify(e.host)}`);
      if (c.userinfo !== undefined) findings.push(`injected userinfo ${JSON.stringify(c.userinfo)}`);
      if (c.path !== e.path) findings.push(`path ${JSON.stringify(c.path)} instead of the configured ${JSON.stringify(e.path)}`);
      if (c.query !== undefined) findings.push(`injected query ${JSON.stringify(c.query)}`);
      if (c.fragment !== undefined) findings.push(`injected fragment ${JSON.stringify(c.fragment)}`);
      return { effect: findings.length > 0, reader: 'fast-uri normalized component', findings };
    },
  };
};
