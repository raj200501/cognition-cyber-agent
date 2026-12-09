'use strict';
// find-my-way GHSA-c96f-x56v-gq3h / CVE-2026-47219: remote DoS via HTTP/2 method.
//
// App pattern (straight from the find-my-way README): a find-my-way router is
// the request handler of a Node server -- `server.on('request', (req, res) =>
// router.lookup(req, res))`. The attacker controls only the request line: the
// HTTP method and the path. Over HTTP/2 the `:method` pseudo-header is an
// arbitrary token (Node's HTTP/1 parser rejects unknown methods, which is why
// this is HTTP/2-specific).
//
// router.lookup() -> find(req.method, ...) does `currentNode = this.trees[method]`.
// In 9.6.0 `this.trees` is a plain `{}` object, so method values that name
// members of Object.prototype -- "constructor", "toString", "__proto__",
// "valueOf", "hasOwnProperty", ... -- resolve to those inherited values instead
// of `undefined`. The `if (currentNode === undefined) return null` guard is
// bypassed and find() then dereferences `currentNode.prefix.length`, throwing a
// TypeError. Thrown synchronously from inside the server's request handler, the
// error is uncaught and takes down the whole server process -> remote DoS.
// 9.7.0 fixes it with `this.trees = Object.create(null)` so the index returns
// `undefined`, find() returns null, and the request falls through to the
// default route.
//
// The harness only performs ordinary application wiring (a loopback HTTP/2 or
// HTTP/1 server + one client request, plus the public find() API). It adds no
// file/exec/eval/network-escape logic of its own; every observable effect comes
// from find-my-way code.
const http2 = require('http2');
const http = require('http');

// A small, representative routing table a real app would register.
function buildRouter(lib) {
  const router = lib({
    defaultRoute: (req, res) => { res.statusCode = 404; res.end('default-route'); }
  });
  router.on('GET', '/', (req, res) => { res.statusCode = 200; res.end('home'); });
  router.on('GET', '/users/:id', (req, res, params) => { res.statusCode = 200; res.end('user:' + params.id); });
  router.on('POST', '/users', (req, res) => { res.statusCode = 201; res.end('created'); });
  router.on('GET', '/files/*', (req, res, params) => { res.statusCode = 200; res.end('file:' + params['*']); });
  return router;
}

// Drive one real HTTP/2 (h2c) request through the router. The server's request
// handler is the vulnerable call site: a method that find() mis-resolves throws
// there, and because that runs in an event-loop callback (not caught by the
// caller) the exception is uncaught and crashes the process -- exactly the DoS
// a deployed server suffers. For a valid method it returns {status, body}.
function h2request(router, method, url) {
  return new Promise((resolve) => {
    const server = http2.createServer();
    server.on('request', (req, res) => { router.lookup(req, res); });
    server.on('error', () => {});
    server.on('sessionError', () => {});
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      const client = http2.connect('http://127.0.0.1:' + port);
      client.on('error', () => {});
      let done = false;
      const finish = (val) => {
        if (done) return;
        done = true;
        try { client.close(); } catch (e) { /* ignore */ }
        try { server.close(); } catch (e) { /* ignore */ }
        resolve(val);
      };
      let status = null;
      let body = '';
      const creq = client.request({ ':method': String(method), ':path': String(url) });
      creq.on('response', (h) => { status = h[':status']; });
      creq.setEncoding('utf8');
      creq.on('data', (c) => { body += c; });
      creq.on('end', () => finish({ status, body }));
      creq.on('error', (e) => finish({ error: e.code || String(e && e.message) }));
      creq.end();
    });
  });
}

// Sibling: the same router behind a Node HTTP/1 server. Node's HTTP/1 parser
// rejects non-standard method tokens before the handler runs, so the polluting
// method values are not reachable this way; included because a real app often
// serves both protocols and the h2 path above is the exposed one.
function h1request(router, method, url) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => { router.lookup(req, res); });
    server.on('error', () => {});
    server.on('clientError', (err, socket) => { try { socket.destroy(); } catch (e) { /* ignore */ } });
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      let done = false;
      const finish = (val) => {
        if (done) return;
        done = true;
        try { server.close(); } catch (e) { /* ignore */ }
        resolve(val);
      };
      const creq = http.request({ host: '127.0.0.1', port, method: String(method), path: String(url) }, (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (c) => { body += c; });
        res.on('end', () => finish({ status: res.statusCode, body }));
      });
      creq.on('error', (e) => finish({ error: e.code || String(e && e.message) }));
      creq.end();
    });
  });
}

module.exports = (lib) => ({
  // PRIMARY vulnerable entry: HTTP/2 server dispatch. Attacker controls method + path.
  lookup: (method, url) => h2request(buildRouter(lib), method, url == null ? '/' : url),

  // Sibling: HTTP/1 server dispatch (same router, method + path attacker-controlled).
  lookupHttp1: (method, url) => h1request(buildRouter(lib), method, url == null ? '/' : url),

  // Sibling: the public find() API called directly. Attacker controls method + path.
  // Returns a normalized, deterministic view of the match decision.
  find: (method, url) => {
    const router = buildRouter(lib);
    const handle = router.find(String(method), url == null ? '/' : String(url));
    return { found: handle !== null, params: handle ? handle.params : null };
  }
});
