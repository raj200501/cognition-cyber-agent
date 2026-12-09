'use strict';
// GHSA-6g55-p6wh-862q  (CVE-2026-45623) -- PostCSS arbitrary file read /
// information disclosure via an attacker-controlled `sourceMappingURL` comment.
//
// App pattern: a CSS asset pipeline / source-map-aware processor runs UNTRUSTED
// CSS (uploaded theme, user stylesheet, blog-comment CSS, third-party build
// input) through PostCSS. When the CSS carries a `/*# sourceMappingURL=PATH */`
// annotation, PostCSS's PreviousMap dereferences PATH on the local filesystem
// with no scheme / allowlist / traversal check and loads the whole file into
// memory (lib/previous-map.js loadFile -> fs.readFileSync). The pipeline pins
// `from` to the stylesheet's real location under the served root -- which does
// NOT protect it, because `path.join(dirname(from), PATH)` still honours `..`.
//
// The attacker controls ONLY the CSS string. Every filesystem effect happens
// inside postcss code; the harness adds no file/exec/eval/network logic. The
// served root is ctx.publicDir; the canary secret lives OUTSIDE it at
// ctx.secretPath (== public/../secret.txt).
module.exports = (lib, ctx) => {
  const path = require('path');
  // PreviousMap is the vulnerable component named in the advisory and the exact
  // code the 8.5.12 patch changes. Load it through the package itself so the
  // read is performed entirely by package code.
  const PreviousMap = ctx.requirePkg('lib/previous-map');

  // A build tool pins `from` to the source stylesheet under the served root.
  const fromPath = path.join(ctx.publicDir, 'styles', 'main.css');

  const view = (pm) => ({
    loaded: pm.text !== undefined,     // did postcss dereference + read a file?
    mapText: pm.text === undefined ? null : pm.text, // bytes postcss read, surfaced as the app would
  });

  return {
    // --- primary: pipeline resolves the previous map referenced by the CSS,
    // with `from` pinned to the served stylesheet (relative `..` traversal). ---
    resolvePrevMap: (css) => view(new PreviousMap(String(css), { from: fromPath })),

    // --- sibling: default options, no `from` (advisory Vector 1, absolute path). ---
    resolvePrevMapNoBase: (css) => view(new PreviousMap(String(css), {})),

    // --- sibling: full public pipeline. postcss().process(css).css triggers the
    // same Input -> PreviousMap read during lazy parsing. Returns the processed
    // CSS the service would send back. ---
    process: (css) => lib([]).process(String(css), { from: fromPath }).css,
  };
};
