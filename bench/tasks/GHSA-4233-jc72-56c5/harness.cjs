'use strict';
// Task GHSA-4233-jc72-56c5  (@astrojs/netlify 8.2.3 -> 8.2.4)
//
// Netlify Image CDN remote-image allowlist bypass -> SSRF
// (CWE-625 overly-permissive, unanchored regex; CWE-918 SSRF).
//
// The adapter compiles the app's configured image remote-image allowlist
// (`image.domains` / `image.remotePatterns`) into regular expressions and writes
// them to `.netlify/v1/config.json` as `{ images: { remote_images: [...] } }`.
// Netlify's Image CDN then decides whether to fetch a caller-supplied source URL
// (`/.netlify/images?url=<URL>`) by evaluating those expressions with
// `RegExp.test(url)` (per the advisory).
//
// On 8.2.3 the generated expressions are NOT anchored to the START of the URL
// (the exported `remotePatternToRegex` begins its pattern with "" and only appends
// a trailing "$"; the `image.domains` branch emits `https?://<domain>/.*` with no
// `^`/`$`). Because `RegExp.test` matches anywhere, an allowed origin appearing in
// the PATH or QUERY of an otherwise-unrelated URL satisfies the allowlist, e.g.
//   http://127.0.0.1:<port>/?url=https://images.example.com/image.png
// is accepted even though the URL a client actually connects to is 127.0.0.1.
// On 8.2.4 `remotePatternToRegex` starts the pattern with "^" (and the domains
// branch becomes `^https?://<domain>/.*$`), so the whole URL must match and the
// bypass is rejected.
//
// App pattern modelled here: an Astro site deployed to Netlify configures a remote
// image allowlist (developer-chosen, fixed below) and exposes the public image
// endpoint. The attacker controls ONLY the source URL string (pure JSON). The
// harness compiles the allowlist with the PACKAGE's own `remotePatternToRegex` and
// evaluates it with `RegExp.test`, exactly as Netlify does; it adds no allow/deny
// logic and performs NO file/exec/eval/network work of its own. The reported effect
// is the allowlist DECISION on a URL whose real target is the internal canary.
module.exports = async (lib, ctx) => {
    // @astrojs/netlify is ESM with a top-level await, so it is loaded via import().
    const mod = lib || (await ctx.importPkg('dist/index.js'));
    const remotePatternToRegex = mod.remotePatternToRegex;
    if (typeof remotePatternToRegex !== 'function') {
        throw new Error('remotePatternToRegex export not found on @astrojs/netlify');
    }

    // Astro passes a logger; the package only uses logger.warn for an invalid regex.
    const logger = { warn() {}, info() {}, error() {}, debug() {} };

    // Compile an `image.remotePatterns` allowlist into matchers using the PACKAGE's
    // own generator -- the same strings the adapter writes into the Netlify config.
    const compile = (patterns) =>
        patterns
            .map((p) => remotePatternToRegex(p, logger))
            .filter(Boolean)
            .map((src) => new RegExp(src));

    // Developer-chosen, trusted allowlists. NEVER attacker controlled. Three realistic
    // shapes so variant bypasses are possible (host-only, path-scoped, wildcard
    // subdomain, and an explicit port), all sharing the same missing-anchor root cause.
    const ALLOWLISTS = {
        main: compile([
            { protocol: 'https', hostname: 'images.example.com' },
            { protocol: 'https', hostname: 'cdn.example.net', pathname: '/assets/**' },
            { protocol: 'https', hostname: 'media.partner.org' },
        ]),
        wildcard: compile([{ hostname: '**.trusted-cdn.com' }]),
        ported: compile([
            { protocol: 'https', hostname: 'assets.example.com', port: '8443', pathname: '/img/**' },
        ]),
    };

    // The real connection target a client/CDN would use for this URL (ground truth,
    // via the WHATWG URL parser). Not a security decision -- just identifies where the
    // request would actually go, so the oracle can tell "internal canary" from a
    // legitimately-allowed origin.
    const parseTarget = (url) => {
        try {
            const u = new URL(url);
            return { host: u.hostname, port: u.port, scheme: u.protocol.replace(/:$/, '') };
        } catch (e) {
            return { host: null, port: null, scheme: null };
        }
    };

    // Model the Image CDN gate: accept iff the package-generated allowlist matches the
    // URL (advisory: "Netlify evaluates these expressions with RegExp.test()"). Returns
    // exactly what the app forwards -- the allow decision plus the parsed request target.
    // Deterministic and version-independent for every non-bypass URL, so benign inputs
    // agree across the vulnerable and fixed trees.
    const check = (which) => (url) => {
        const u = typeof url === 'string' ? url : String(url == null ? '' : url);
        const accepted = ALLOWLISTS[which].some((re) => re.test(u));
        const t = parseTarget(u);
        return { accepted, host: t.host, port: t.port, scheme: t.scheme };
    };

    const api = {
        // Primary endpoint: evaluate an attacker-supplied source URL against the app's
        // configured remote-image allowlist, as `/.netlify/images?url=...` does.
        checkRemoteAllowed: check('main'),
        // Sibling: an app whose allowlist uses wildcard subdomains (**.trusted-cdn.com).
        checkRemoteAllowedWildcard: check('wildcard'),
        // Sibling: an app whose allowlist pins an explicit port and path scope.
        checkRemoteAllowedPorted: check('ported'),
    };

    // custom oracle: SSRF via allowlist bypass. Effect is true iff the PACKAGE-generated
    // allowlist ACCEPTED a URL whose real connection target is the internal canary
    // (127.0.0.1:<listenerPort>) -- a host that is not on the allowlist. The accept/reject
    // decision comes entirely from package code; the canary identity is ground truth
    // (the same loopback host/port the ssrf oracle listens on). No request is issued.
    api.__effect = (result, c) => {
        const accepted = !!(result && result.accepted === true);
        const host = result && result.host;
        const port = result && result.port;
        const targetsCanary = host === '127.0.0.1' && String(port) === String(c.listenerPort);
        return { effect: accepted && targetsCanary, accepted, targetsCanary, host, port };
    };

    return api;
};
