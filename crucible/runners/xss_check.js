'use strict';
// Reads HTML on stdin, parses it as a browser would (parse5 = WHATWG algorithm),
// prints a JSON list of script-capable constructs that survived sanitization.
const parse5 = require('parse5');

const URL_ATTRS = new Set(['href', 'src', 'action', 'formaction', 'xlink:href', 'data', 'poster', 'background', 'lowsrc', 'dynsrc', 'codebase', 'ping', 'cite', 'longdesc', 'manifest', 'icon', 'profile', 'usemap', 'classid', 'archive']);
const DANGEROUS_TAGS = new Set(['script', 'iframe', 'frame', 'object', 'embed', 'applet', 'base', 'meta', 'svg:script', 'math:maction']);

function isJsUrl(v) {
  // browsers strip ASCII whitespace/control chars before scheme detection
  const s = String(v).replace(/[\u0000- \u007f- ]/g, '').toLowerCase();
  return s.startsWith('javascript:') || s.startsWith('vbscript:') || s.startsWith('data:text/html') || s.startsWith('data:image/svg+xml') || s.startsWith('data:application/xhtml');
}

let input = '';
process.stdin.on('data', (d) => { input += d; });
process.stdin.on('end', () => {
  const found = [];
  const frag = parse5.parseFragment(input);
  const walk = (node) => {
    if (!node) return;
    const tag = node.tagName || node.nodeName;
    if (tag && node.attrs !== undefined) {
      const ns = node.namespaceURI || '';
      const qual = ns.includes('svg') ? 'svg:' + tag : ns.includes('Math') ? 'math:' + tag : tag;
      if (tag === 'script' || DANGEROUS_TAGS.has(qual) || (tag === 'meta' && (node.attrs || []).some((a) => a.name === 'http-equiv'))) {
        if (!(tag === 'meta' && !(node.attrs || []).some((a) => a.name === 'http-equiv'))) found.push(`<${qual}> element`);
      }
      for (const a of node.attrs || []) {
        const name = (a.prefix ? a.prefix + ':' : '') + a.name;
        if (/^on/i.test(a.name)) found.push(`${qual}[${name}] event handler`);
        if (URL_ATTRS.has(name.toLowerCase()) && isJsUrl(a.value)) found.push(`${qual}[${name}]=${JSON.stringify(a.value).slice(0, 80)}`);
        if (a.name === 'srcdoc') found.push(`${qual}[srcdoc]`);
        if (a.name === 'style' && /expression\s*\(|javascript:/i.test(a.value)) found.push(`${qual}[style] script`);
        if ((tag === 'animate' || tag === 'set') && (a.name === 'to' || a.name === 'values' || a.name === 'from') && isJsUrl(a.value)) found.push(`${qual}[${a.name}] animates to js url`);
      }
    }
    for (const c of node.childNodes || []) walk(c);
    if (node.content) walk(node.content); // <template> contents
  };
  walk(frag);
  process.stdout.write(JSON.stringify([...new Set(found)]));
});
