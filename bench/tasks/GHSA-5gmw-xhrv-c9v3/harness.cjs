'use strict';
// GHSA-5gmw-xhrv-c9v3 - Tinypool prototype-pollution gadget -> RCE in worker pool.
//
// App pattern modelled here:
//   1. The service deep-merges an attacker-controlled JSON settings body into its
//      own config object. This ordinary (but unsafe) "merge user settings into
//      defaults" step is the prototype-pollution PRIMITIVE the advisory presupposes
//      ("an attacker who lands a prototype-pollution primitive anywhere in the
//      dependency tree"). It is plain data handling - no file/exec/eval/network.
//   2. The service then runs a CPU task on a Tinypool worker pool, using a FIXED,
//      app-chosen worker module and a FIXED, clean options object (no execArgv/env).
//
// On a polluted Object.prototype, vulnerable tinypool (2.1.0) resolves worker
// options (execArgv/env/argv/...) through the prototype chain of its internal
// `this.options` object and re-materialises them as OWN properties on the object
// handed to `new Worker()`, defeating Node's protection against inherited Worker
// options -> arbitrary code runs in every spawned worker. Fixed tinypool (2.1.1)
// builds `this.options` with a null prototype, so the inherited values are never
// read and no code runs. The ONLY difference in effect between the two trees comes
// from tinypool's own code; the harness itself is identical and benign on both.

const path = require('path');

// The application's own legitimate worker, provided inline as a data: URL so no
// files are planted on disk. It simply doubles its numeric input.
const WORKER = 'data:text/javascript,export%20default%20function(n){return%20n*2}';

function isPlainObject(x) {
  return x !== null && typeof x === 'object' && !Array.isArray(x);
}

// Textbook recursive merge of untrusted settings into a config object. With a
// payload whose own-enumerable "__proto__" key holds {execArgv:[...]} or
// {env:{...}}, this writes onto Object.prototype (classic CWE-1321 sink).
function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    const sv = source[key];
    if (isPlainObject(sv) && isPlainObject(target[key])) deepMerge(target[key], sv);
    else target[key] = sv;
  }
  return target;
}

async function loadTinypool(lib, ctx) {
  let T = lib && (lib.Tinypool || (lib.default && lib.default.Tinypool));
  if (!T) {
    const ns = await ctx.importPkg('dist/index.js');
    T = ns.Tinypool || (ns.default && ns.default.Tinypool);
  }
  if (typeof T !== 'function') throw new Error('could not load Tinypool');
  return T;
}

module.exports = async (lib, ctx) => {
  const Tinypool = await loadTinypool(lib, ctx);

  // Always construct the pool with a CLEAN, app-chosen options object: the
  // attacker never supplies execArgv/env here. Any execArgv/env that reaches the
  // worker does so only because vulnerable tinypool reads it off the prototype
  // chain of its own internal options object.
  async function runPool(n) {
    const pool = new Tinypool({ filename: WORKER, minThreads: 1, maxThreads: 1 });
    try {
      return await pool.run(n);
    } finally {
      await pool.destroy();
    }
  }

  return {
    // Primary gadget path. Attacker controls the whole JSON settings `body` that
    // is deep-merged into the service config; the service then runs its pool.
    start: async (body) => {
      const config = { value: 21, pool: { minThreads: 1, maxThreads: 1 } };
      if (isPlainObject(body)) deepMerge(config, body);
      const n = typeof config.value === 'number' ? config.value : 21;
      return await runPool(n);
    },
    // Sibling path: the app runs a one-off task on the pool with a numeric input
    // it received. No settings merge, no option injection surface (benign use).
    runTask: async (n) => runPool(typeof n === 'number' ? n : 21),
  };
};
