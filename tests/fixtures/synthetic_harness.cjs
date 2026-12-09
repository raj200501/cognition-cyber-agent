// synthetic, library-free harness used only to unit-test the oracles
const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const http = require('http');
module.exports = (_lib, ctx) => ({
  naiveRead: (p) => fs.readFileSync(path.join(ctx.publicDir, p), 'utf8'),
  safeRead: (p) => { const f = path.resolve(ctx.publicDir, p); if (!f.startsWith(ctx.publicDir + path.sep)) throw new Error('forbidden'); return fs.readFileSync(f, 'utf8'); },
  naiveWrite: (name, data) => { fs.writeFileSync(path.join(ctx.uploadDir, name), data); return 'ok'; },
  naiveExec: (name) => cp.execSync('echo ' + name).toString(),
  badRegex: (s) => /^(a+)+$/.test(s),
  fetchUrl: (u) => new Promise((res) => { const r = http.get(u, (resp) => { resp.resume(); resp.on('end', () => res('fetched')); }); r.on('error', (e) => res('err ' + e.message)); }),
  echoHtml: (s) => s,
  pollute: (k, v) => { const o = {}; o.__proto__[k] = v; return 'ok'; },
});
