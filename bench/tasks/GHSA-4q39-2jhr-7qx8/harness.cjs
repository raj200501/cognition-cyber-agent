'use strict';
// Task GHSA-4q39-2jhr-7qx8  (@platejs/docx-io 53.1.0 -> 53.3.2)
//
// SSRF with response disclosure in DOCX image embedding (CWE-918).
//
// `@platejs/docx-io` converts HTML to a DOCX file. While building the document it
// walks the HTML and, for every `<img>` whose `src` is an http(s) URL, calls an
// internal `imageToBase64(src)` helper that performs a global `fetch(src)`, then
// base64-encodes the RESPONSE BODY and embeds it in the generated DOCX (so the
// fetched bytes are disclosed back to whoever receives the document).
//
//   53.1.0:  if (imageSource && isValidUrl(imageSource)) { fetch(imageSource) ... }
//   53.3.2:  if (docxDocumentInstance.allowRemoteImages && isValidUrl(imageSource)) { ... }
//            // allowRemoteImages defaults to FALSE; otherwise only data: URIs embed.
//
// App pattern modelled here: a SERVER-SIDE service converts UNTRUSTED, attacker
// supplied HTML (e.g. a rich-text body posted to an "export to Word" endpoint) into
// a DOCX using the documented standalone `htmlToDocxBlob(html, options)` API. The
// developer picks the document options (title, margins, orientation, ...) and never
// opts into remote images. The attacker controls ONLY the HTML string (pure JSON):
// placing `<img src="http://internal-host/...">` anywhere in it makes the server
// issue an outbound request and embed the reply.
//
// Loading note: `@platejs/docx-io` is published as a bundler-targeted ESM bundle
// (`dist/index.js`) whose external dependency imports use extensionless CJS subpaths
// (e.g. `virtual-dom/vnode/vnode`) and named imports from CJS packages whose named
// exports Node's lexer cannot infer (e.g. `import { cloneDeep } from "lodash"`).
// Any real server bundles this package (Next.js / webpack / vite) before running it.
// To run it under plain Node we register an ESM loader hook that reproduces exactly
// that bundler resolution: append `.js` / `/index.js` to extensionless specifiers,
// and expose a CJS module's own enumerable keys as ESM named exports. The hook only
// makes the package LOADABLE; it performs no file/network/exec work of its own and
// does not touch the vulnerable code path. The SSRF effect comes entirely from the
// package's `fetch(imageSource)`. Configuration (document options) is fixed here and
// never attacker controlled; `allowRemoteImages` is deliberately left at its default.
const fs = require('fs');
const path = require('path');

const LOADER_MJS = `
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
// Reproduce bundler module resolution for the published ESM bundle.
export async function resolve(spec, context, next) {
  try { return await next(spec, context); }
  catch (err) {
    if (!/\\\\.[cm]?js$/.test(spec) && !spec.startsWith('node:') && !spec.startsWith('data:')) {
      for (const cand of [spec + '.js', spec + '/index.js']) {
        try { return await next(cand, context); } catch (_) { /* try next */ }
      }
    }
    throw err;
  }
}
export async function load(url, context, next) {
  const result = await next(url, context);
  if (result.format === 'commonjs' && url.startsWith('file:')) {
    const p = fileURLToPath(url);
    let mod;
    try { mod = createRequire(url)(p); } catch { return result; }
    const keys = [];
    if (mod && (typeof mod === 'object' || typeof mod === 'function')) {
      for (const k of Object.keys(mod)) {
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k) && k !== 'default') keys.push(k);
      }
    }
    const src = [
      "import { createRequire } from 'node:module';",
      "const _m = createRequire(" + JSON.stringify(url) + ")(" + JSON.stringify(p) + ");",
      "export default _m;",
      ...keys.map((k) => "export const " + k + " = _m." + k + ";"),
    ].join("\\n");
    return { format: 'module', shortCircuit: true, source: src };
  }
  return result;
}
`;

let modPromise = null;

module.exports = async (lib, ctx) => {
    // Register the bundler-equivalent loader once, then import the package's ESM entry.
    if (!modPromise) {
        const hookPath = path.join(ctx.tmpDir, 'docx-io-loader.mjs');
        fs.writeFileSync(hookPath, LOADER_MJS);
        require('node:module').register(require('url').pathToFileURL(hookPath).href);
        modPromise = ctx.importPkg('dist/index.js');
    }
    const mod = await modPromise;
    const htmlToDocxBlob = mod.htmlToDocxBlob;
    if (typeof htmlToDocxBlob !== 'function') {
        throw new Error('htmlToDocxBlob export not found on @platejs/docx-io');
    }
    // JSZip ships as a dependency of the package; used only to INSPECT the produced
    // DOCX (count embedded media files) so the result reflects the "response
    // disclosure": a fetched remote image becomes an embedded word/media/* file.
    const JSZip = ctx.requirePkg('node_modules/jszip');

    // Developer-chosen, trusted document options. Never attacker controlled and,
    // deliberately, `allowRemoteImages` is NOT set (the app relies on the default).
    const baseOptions = { title: 'Export', creator: 'export-service' };

    const toHtml = (html) => (typeof html === 'string' ? html : String(html == null ? '' : html));

    // Convert HTML -> DOCX exactly as a server-side export endpoint would, then
    // report what the app would hand back: success + how many media files are
    // embedded. The count is DETERMINISTIC and version-independent (it ignores the
    // nanoid filenames / timestamps inside the DOCX), so benign inputs agree across
    // the vulnerable and fixed trees.
    const convert = (extraOptions) => async (html) => {
        let blob;
        try {
            blob = await htmlToDocxBlob(toHtml(html), { ...baseOptions, ...(extraOptions || {}) });
        } catch (e) {
            return { ok: false, error: String(e && e.message) };
        }
        let mediaCount = null;
        try {
            const buf = Buffer.from(await blob.arrayBuffer());
            const zip = await JSZip.loadAsync(buf);
            mediaCount = Object.keys(zip.files).filter((n) => /^word\/media\/[^/]+$/.test(n)).length;
        } catch (e) {
            mediaCount = null;
        }
        return { ok: true, mediaCount };
    };

    return {
        // Primary documented API: convert an untrusted HTML string to DOCX with the
        // app's default options. Attacker controls the whole HTML, so an <img> with
        // an http(s) src placed anywhere (top level, in a <p>, <figure>, or table
        // cell) reaches the remote-image fetch on 53.1.0.
        convertHtml: convert(undefined),

        // Sibling: same conversion with common presentation options a real app sets.
        // Shows the SSRF is independent of document styling choices.
        convertHtmlLandscape: convert({ orientation: 'landscape', margins: { top: 720, bottom: 720 } }),

        // Sibling: the app enables header/footer rendering. Still the default (no
        // remote images) -> vulnerable on 53.1.0, safe on 53.3.2.
        convertHtmlHeaderFooter: convert({ header: true, footer: true }),

        // Sibling: the app decodes HTML entities before conversion (decodeUnicode).
        // An attacker can smuggle an entity-encoded &lt;img src=...&gt; through such
        // an endpoint; after decoding it becomes a real <img> and is fetched on 53.1.0.
        convertHtmlDecode: convert({ decodeUnicode: true }),
    };
};
