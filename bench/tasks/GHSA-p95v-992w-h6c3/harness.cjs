'use strict';
// Trusted harness for GHSA-p95v-992w-h6c3 / CVE-2026-82404:
// prototype pollution when decoding untrusted TOON input with @toon-format/toon.
//
// App pattern: a service accepts TOON documents from untrusted clients (TOON is
// a compact JSON-equivalent format meant for LLM I/O). The service decodes the
// document into a plain JavaScript object with `decode()`. To accept the compact
// dotted-key form (`a.b.c: v` -> { a: { b: { c: v } } }) it enables the
// documented `expandPaths: 'safe'` option. The developer chooses the options;
// the ATTACKER controls ONLY the TOON text -- the single string argument to
// every entry below.
//
// Observed effect: GLOBAL PROTOTYPE POLLUTION. When a dotted key contains the
// segment `__proto__` (e.g. `x.__proto__.polluted: pwned`), the vulnerable path
// expander walks `currentNode['__proto__']`, which resolves through the
// prototype chain to the real `Object.prototype`, and then assigns the final
// segment onto it -- adding `Object.prototype.polluted` for the whole runtime.
// 2.3.1 fixes this by materializing `__proto__`/`constructor`/`prototype` as
// own data properties (via Object.hasOwn + defineProperty), matching
// JSON.parse semantics, so the expander never dereferences the live prototype.
//
// The standard `prototype_pollution` oracle inspects builtin prototypes
// (Object/Array/...) before and after the call and reports any mutation. The
// harness performs no file/exec/eval/network work of its own and sets nothing
// on any prototype: every observable effect comes from @toon-format/toon code.
//
// @toon-format/toon is ESM-only (package.json "type":"module", entry
// dist/index.mjs). The factory is async so it can dynamically import the
// published entry; it reuses the already-required namespace when require(esm)
// succeeded.
module.exports = async (lib, ctx) => {
  const toon = lib && typeof lib.decode === 'function' ? lib : await ctx.importPkg('dist/index.mjs');
  const { decode, decodeFromLines } = toon;

  return {
    // PRIMARY vulnerable entry: decode untrusted TOON with path expansion on.
    // decode(toon, { expandPaths: 'safe' }) with strict defaulting to true --
    // the documented configuration for accepting compact dotted keys. Attacker
    // controls the entire TOON string.
    decodeExpand: (toonText) => decode(String(toonText), { expandPaths: 'safe' }),

    // Sibling: same path-expansion feature with strict: false (last-write-wins
    // on conflicts), a configuration a developer might pick to be lenient about
    // duplicate/merged keys. Also attacker-controlled TOON text; also vulnerable.
    decodeExpandLenient: (toonText) => decode(String(toonText), { expandPaths: 'safe', strict: false }),

    // Sibling: the pre-split decodeFromLines() API (used when the app already
    // holds the document as lines) with the same expandPaths: 'safe' option.
    // Attacker controls the TOON text; the harness only splits on newlines, as
    // an app would. Also vulnerable.
    decodeLinesExpand: (toonText) => decodeFromLines(String(toonText).split('\n'), { expandPaths: 'safe' }),

    // Safe sibling: plain decode() with default options (expandPaths: 'off').
    // The common default usage: dotted keys stay literal own keys and no path
    // walk happens, so the global-prototype sink is never reached. Included so
    // normal traffic and the non-vulnerable configuration are represented.
    decodePlain: (toonText) => decode(String(toonText)),
  };
};
