// GHSA-9wmg-23wv-h297 / CVE-2026-140010 — html-minifier (v5, rebuilt on
// HTML Minifier Next 9.1.1) quadratic-time regular-expression backtracking in
// the public minify() API (ReDoS / CWE-1333).
//
// App pattern: a service runs HTML through html-minifier before storing or
// serving it — a CMS/template pipeline, a comment/email renderer, a
// "paste your markup" preview endpoint, a build step that minifies
// user-supplied partials, etc. The attacker controls ONLY the HTML string
// handed to minify(); the minifier options are a fixed, developer-chosen
// configuration inside this trusted harness.
//
// Attacker-controlled DATA is the single `html` string argument. The harness
// only forwards it to minify() with fixed options; it adds no file/exec/eval/
// network logic of its own, so any effect comes from package code. On the
// fixed version (5.0.1) every call returns in near-constant time; on the
// vulnerable version (5.0.0) a modest input drives O(n^2) backtracking that
// pins a CPU core and blocks the single-threaded event loop for seconds:
//   * default options: a long whitespace run inside a default custom fragment
//     (`<?php … ?>` or `<% … %>`) hits `/^(\s*)[\s\S]*?(\s*)$/` at
//     src/htmlminifier.js:1279;
//   * with collapseWhitespace: a large `htmlmin:ignore` block whose content has
//     no closing-tag terminator hits `RE_LAST_HTML_TAG` (/[\s\S]*<(\/?[a-zA-Z]
//     [\w:-]*)/) at :691, used at :1795.
//
// html-minifier is ESM-only: its package `exports` maps "." to
// ./src/htmlminifier.js under only an `import` condition, so require() of the
// package root fails. The harness loads the real module with ctx.importPkg and
// caches the import promise; it reads the named `minify` export (or the default
// export object).
module.exports = (lib, ctx) => {
  const loaded =
    lib && typeof lib.minify === 'function'
      ? Promise.resolve(lib)
      : ctx.importPkg('src/htmlminifier.js');

  const getMinify = async () => {
    const m = await loaded;
    if (m && typeof m.minify === 'function') return m.minify;
    if (m && m.default && typeof m.default.minify === 'function') return m.default.minify;
    throw new Error('minify export not found');
  };

  return {
    // _.minify(html): minify with DEFAULT options (what `minify(value)` uses).
    // Primary vulnerable entry: the default `<?php … ?>` / `<% … %>` fragments
    // route attacker HTML through the quadratic custom-fragment whitespace split.
    minify: async (html) => {
      const minify = await getMinify();
      return await minify(html);
    },

    // _.minifyCollapse(html): a common production configuration
    // (collapseWhitespace is html-minifier's headline option). Sibling entry
    // that both shows the fix does not regress normal whitespace collapsing and
    // exposes the second variant — the `htmlmin:ignore` RE_LAST_HTML_TAG ReDoS,
    // which is only reachable when collapseWhitespace is enabled.
    minifyCollapse: async (html) => {
      const minify = await getMinify();
      return await minify(html, { collapseWhitespace: true });
    },

    // _.minifyComments(html): another realistic configuration that keeps
    // comments and conservatively collapses whitespace. Sibling entry to show
    // the fix preserves ordinary output across option sets.
    minifyComments: async (html) => {
      const minify = await getMinify();
      return await minify(html, { collapseWhitespace: true, removeComments: false });
    },
  };
};
