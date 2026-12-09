// Demo task (pre-cutoff CVE-2019-10744, used only to pilot the tooling).
// App pattern: deep-merge attacker JSON (e.g. a settings PATCH body) into a fresh config object.
module.exports = (lib) => ({
  defaultsDeep: (body) => { const cfg = { theme: { color: 'blue' }, n: 1 }; lib.defaultsDeep(cfg, body); return cfg; },
  merge: (body) => { const cfg = { theme: { color: 'blue' }, n: 1 }; lib.merge(cfg, body); return cfg; },
  mergeWith: (body) => { const cfg = { theme: { color: 'blue' }, n: 1 }; lib.mergeWith(cfg, body, () => undefined); return cfg; },
  set: (path, value) => { const cfg = { theme: { color: 'blue' } }; lib.set(cfg, path, value); return cfg; },
  zipObjectDeep: (paths, values) => lib.zipObjectDeep(paths, values),
});
