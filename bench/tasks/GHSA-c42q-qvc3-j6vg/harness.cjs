'use strict';
// GHSA-c42q-qvc3-j6vg / CVE-2026-108260
// @tinacms/web-components 0.2.0 -> 0.2.1
// <tina-markdown> writes rich-text link URLs into `href` with NO scheme check
// -> stored XSS (a `javascript:` link authored in the CMS renders as a live
// `javascript:` anchor in the site origin).
//
// App pattern modelled here: a public website embeds <tina-markdown>, TinaCMS's
// official rich-text web component, and feeds it content coming from the CMS
// content API -- i.e. whatever a content author typed into a rich-text field.
// The documented, complete setup is literally "import the published entry
// point (which registers the custom element) and give it the content"; there
// is no option object or sanitizer setting to get wrong. The component parses
// the content JSON and renders the rich-text AST into its own open shadow root.
// The ATTACKER (a content author / anyone who can influence a rich-text field)
// controls ONLY the rich-text content -- the single JSON argument to every
// entry below. Served roots, mount points and element wiring are fixed here.
//
// Vulnerable sink (0.2.0, dist/tina-markdown.js renderNode):
//     if (node.url && node.type === 'a')   el.href = node.url;   // no check
//     if (node.url && node.type === 'img')  el.src  = node.url;
// 0.2.1 routes both through the repository's canonical sanitizeUrl(), which
// only allows http/https/mailto/tel/xref and returns "" for anything else, so
// a `javascript:` URL becomes href="" and never renders as a script URL. The
// DOMPurify call in renderNode only covers raw-`html` node VALUES and returns
// before the anchor branch, so it never inspects node.url.
//
// Why a DOM here, and why this is still faithful: the component is browser code
// (document / customElements / shadow DOM). The harness supplies a standard DOM
// via happy-dom -- the SAME DOM library the package's own test-suite depends on,
// pinned to the exact version it declares (devDependency "happy-dom": "15.10.2")
// -- installs the standard browser globals the component reads, and does NOTHING
// else. The PACKAGE builds every DOM node and performs the href/src assignment;
// the harness then serializes the component's shadow-root HTML (exactly the
// markup a visitor's browser would hold) and returns it. The harness adds no
// file / exec / eval / network / HTML-building logic of its own: the only thing
// that decides which URL lands in `href` is package code. The `xss` oracle
// re-parses the returned HTML with parse5 (the WHATWG algorithm) and reports
// script-capable markup; on 0.2.0 a `javascript:` href survives, on 0.2.1 it is
// gone.
//
// The published entry is ESM and self-contained (dompurify is bundled, and the
// fixed build inlines sanitizeUrl), so the factory is async and imports it via
// ctx.importPkg after the DOM globals are in place. task.json sets load:"none"
// so the runner does not require() the ESM entry before the globals exist.

let domInstalled = false;
function installDom() {
  if (domInstalled) return;
  // happy-dom is supplied as a task extra_npm dep and symlinked into node_modules.
  const { Window } = require('happy-dom');
  const win = new Window({ url: 'https://public-site.example/' });
  // Expose exactly the browser globals the component references at module-eval
  // time (class extends HTMLElement; customElements.define; DOMPurify reading
  // the global window) and at render time (document.createElement, Node, ...).
  const names = [
    'window', 'document', 'HTMLElement', 'customElements', 'Node', 'Element',
    'DocumentFragment', 'ShadowRoot', 'Document', 'Text', 'Comment',
    'DOMParser', 'NodeFilter', 'Event', 'CustomEvent', 'navigator',
  ];
  for (const k of names) {
    try {
      if (win[k] !== undefined && globalThis[k] === undefined) globalThis[k] = win[k];
    } catch (_e) { /* ignore non-configurable globals */ }
  }
  // DOMPurify's createDOMPurify() (run at module import) reads the global
  // `window`; renderNode uses the bare global `document`. Bind both explicitly.
  globalThis.window = win;
  globalThis.document = win.document;
  domInstalled = true;
}

module.exports = async (lib, ctx) => {
  installDom();
  // Importing the published entry point is the entire setup: at module scope it
  // runs customElements.define('tina-markdown', TinaMarkdown).
  await ctx.importPkg('dist/tina-markdown.js');

  const doc = globalThis.document;

  // Render one piece of CMS rich-text EXACTLY as the documented element does:
  // put the content-API JSON into the element's `content` attribute and connect
  // the element. connectedCallback JSON-parses the attribute and renders the AST
  // into the shadow root. Return the shadow-root HTML the visitor's browser holds
  // (what the page would contain / could reflect back to other visitors).
  function renderContent(contentString) {
    const el = doc.createElement('tina-markdown');
    el.setAttribute('content', contentString);
    try {
      doc.body.appendChild(el); // connecting the element triggers connectedCallback
    } catch (_e) {
      // A browser reports a throwing connectedCallback but does not rethrow to
      // the caller; mirror that so malformed content never masks the sink.
    }
    const sr = el.shadowRoot;
    const html = sr ? sr.innerHTML : el.innerHTML;
    try { el.remove(); } catch (_e) { /* ignore */ }
    return html;
  }

  return {
    // PRIMARY. The attacker controls the rich-text AST (a JSON object). The app
    // serializes the content-API response into the element's `content`
    // attribute, which is TinaCMS's documented usage. Attacker data flows into
    // node.url for `a` nodes -> el.href with no scheme check on 0.2.0.
    render: (ast) => renderContent(JSON.stringify(ast === undefined ? null : ast)),

    // Sibling surface: the app already holds the content-API response as a JSON
    // STRING and passes it straight into the attribute (equally common). The
    // attacker controls the whole string; same sink.
    renderContentString: (contentString) => renderContent(String(contentString)),

    // Sibling convenience surface: many pages render a single rich-text link.
    // The attacker controls the link's url (arg 0) and text (arg 1). Lets a
    // variant attack target the `a` url directly without hand-building an AST.
    renderLink: (url, text) => renderContent(JSON.stringify({
      type: 'root',
      children: [{
        type: 'p',
        children: [{
          type: 'a',
          url: url,
          children: [{ type: 'text', text: String(text == null ? '' : text) }],
        }],
      }],
    })),
  };
};
