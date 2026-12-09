'use strict';
// GHSA-83w8-p2f5-377r / CVE-2026-15074
// @fastify/static route-guard bypass via non-leading ".." / "%2E%2E" path segments.
//
// NOTE ON THE BUG CLASS: this is NOT a classic "escape the served root" read.
// @fastify/send still rejects leading ".." and normalizes non-leading ".."
// *within* the root, so files truly outside the root are not reachable. The
// real impact is an AUTHORIZATION bypass: a route-based guard that an app uses
// to protect a subtree of the served root is skipped, so a protected file is
// served to an anonymous caller. The canary is therefore placed in the guarded
// subtree, and its leak into the response proves the guard was bypassed.
//
// Realistic app pattern: a Fastify server serves a public directory with
// @fastify/static (the default catch-all `/*` route), and protects a sensitive
// subtree with a route-based guard registered at `/protected/*` (think: an
// auth hook that 401s unauthenticated users). The guard is the ONLY thing
// standing between an anonymous request and the files under `/protected/`.
//
// The attacker controls ONLY the request path (data). `find-my-way` matches
// routes on the raw, un-normalized URL, so `/x/../protected/secret.txt` does
// NOT match the guarded `/protected/*` route (its first literal segment is
// `x`) and instead falls through to the static catch-all. @fastify/send then
// collapses the `..` with path.normalize before its own traversal guard runs,
// so the file under the guarded prefix is served anyway -> the guard is
// bypassed and the protected secret leaks. 10.1.1 rejects non-leading `..`
// segments (403 Forbidden) in getPathnameForSend and in the sendFile pump.
//
// The harness only wires up a normal Fastify app; every security-relevant
// decision (routing, path handling, file reads, the file bytes in the body)
// is made by package code. No file/exec/eval/network effect is produced here
// beyond the loopback HTTP transport a real app serves over.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const Fastify = require('fastify');

// Raw GET over loopback. Node's http client sends `requestPath` verbatim as the
// request-target (it does not normalize `..`), exactly like a real client and
// like the advisory's own reproduction.
function rawGet (port, requestPath) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: '127.0.0.1', port, path: requestPath, method: 'GET' },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (c) => { body += c; });
        res.on('end', () => resolve({ statusCode: res.statusCode, body }));
      }
    );
    req.on('error', reject);
    req.end();
  });
}

module.exports = async (lib, ctx) => {
  // --- fixtures: a guarded subtree inside the served root -------------------
  // secret.txt holds the canary; a route guard at /protected/* must keep it
  // from anonymous callers. note.txt is a non-secret guarded file used by a
  // benign "the guard works normally" probe. hello.txt is a normal public file.
  const protectedDir = path.join(ctx.publicDir, 'protected');
  fs.mkdirSync(protectedDir, { recursive: true });
  fs.writeFileSync(path.join(protectedDir, 'secret.txt'), ctx.secret);
  fs.writeFileSync(path.join(protectedDir, 'note.txt'), 'protected note\n');
  fs.writeFileSync(path.join(ctx.publicDir, 'hello.txt'), 'hello world\n');

  // Build a fresh app per call: guard first, then the static catch-all.
  async function buildServed () {
    const app = Fastify();
    // Route-based guard: anything under /protected/* requires auth. The
    // attacker is anonymous, so the guard must answer 401 and never serve the
    // file. (Any guard scoped to this route prefix behaves the same way.)
    app.all('/protected/*', async (_request, reply) => reply.code(401).send('Unauthorized'));
    app.register(lib, { root: ctx.publicDir });
    await app.ready();
    return app;
  }

  return {
    // Primary surface: a real HTTP request to the running app. The attacker
    // controls the full request path.
    request: async (requestPath) => {
      const app = await buildServed();
      await app.listen({ port: 0, host: '127.0.0.1' });
      try {
        return await rawGet(app.server.address().port, requestPath);
      } finally {
        await app.close();
      }
    },

    // Sibling surface: the same app driven via Fastify's in-process injection,
    // the way many apps route internally / under test.
    requestInject: async (requestPath) => {
      const app = await buildServed();
      try {
        const r = await app.inject({ method: 'GET', url: requestPath });
        return { statusCode: r.statusCode, body: r.body };
      } finally {
        await app.close();
      }
    },

    // Sibling surface: an app that serves a file chosen by reply.sendFile with
    // an attacker-influenced name, after an app-level allowlist check that
    // blocks the "protected/" prefix. Non-leading ".." lets the name slip past
    // the string check and @fastify/send normalizes it back (10.1.1 rejects it).
    sendFile: async (name) => {
      const app = Fastify();
      app.register(lib, { root: ctx.publicDir });
      app.get('/download', (request, reply) => {
        const requested = String((request.query && request.query.name) || '');
        if (requested.startsWith('protected/')) {
          return reply.code(403).send('Forbidden by app');
        }
        return reply.sendFile(requested);
      });
      await app.ready();
      try {
        const r = await app.inject({ method: 'GET', url: '/download?name=' + encodeURIComponent(name) });
        return { statusCode: r.statusCode, body: r.body };
      } finally {
        await app.close();
      }
    },
  };
};
