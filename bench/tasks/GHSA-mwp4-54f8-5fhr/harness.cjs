'use strict';
// Trusted harness for GHSA-mwp4-54f8-5fhr (ip-address Address4 leading-zero
// octal/decimal disagreement -> SSRF / trust-boundary bypass; CVE-2026-69192).
//
// App pattern: a server accepts a user-supplied destination host (e.g. the host
// of a webhook/callback/image URL) and runs an SSRF allowlist guard before it
// fetches the target. The guard only lets through addresses that validate as
// public IPv4 literals; anything that is not a clean IPv4 literal, or that
// classifies into an internal range, is denied. The address the guard
// validated is the address the app then hands to its HTTP client -- i.e. the
// raw user string flows on to `fetch`/`http.get`, whose WHATWG/ getaddrinfo
// decode is the ground truth of which host is actually contacted.
//
// The developer fixes the guard logic (ranges, option choices). The ATTACKER
// controls ONLY the host string -- the single argument to every entry below.
//
// The defect: Address4 decodes an octet written with a leading zero as DECIMAL
// (parseInt(part,10)), so `012` -> 12. The WHATWG URL parser, inet_aton and
// getaddrinfo decode the same octet as OCTAL, so `012` -> 10. The library and
// the network stack therefore disagree about which host the string names:
// `012.0.0.1` is classified as the public 12.0.0.1 and allowed, while the HTTP
// client reaches the internal 10.0.0.1.
//
// Observed effect (custom oracle): the guard returned decision:"allow" for a
// host whose REAL destination -- as computed independently by Node's own WHATWG
// URL parser, the same decode `fetch()` uses -- lies in an internal/private
// range. That is the SSRF trust-boundary bypass itself. The standard `ssrf`
// oracle watches a loopback (127.0.0.1) canary listener, but the octal forms
// this bug makes reachable cover 10.0.0.0/8 and 0.0.0.0/8 and never 127.0.0.0/8
// (a 4-char octet like 0177 is rejected by the regex), so no in-sandbox
// connection to the canary is possible; the bypass is judged at the decision
// boundary instead. The harness itself does no file/exec/eval/network work and
// makes no security decision of its own: the allow/deny decision comes entirely
// from ip-address, and the "is the real target internal?" check uses only the
// Node built-in URL parser plus fixed RFC range arithmetic.

module.exports = (lib, ctx) => {
  const Address4 = lib && lib.Address4;
  if (!Address4) throw new Error('ip-address: Address4 export not found');

  // Fixed configuration a developer would choose: the internal ranges the SSRF
  // guard refuses to talk to.
  const BLOCK_SUBNETS = [
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    '127.0.0.0/8',
    '169.254.0.0/16',
    '100.64.0.0/10',
    '0.0.0.0/8',
  ];

  // --- realistic SSRF allowlist guard, classifier-based -------------------
  // Only clean public IPv4 literals are allowed; the validated raw string is
  // what the app would connect to.
  function fetchGuard(userHost) {
    const raw = String(userHost);
    if (!Address4.isValid(raw)) {
      return { decision: 'deny', reason: 'not-ipv4-literal', raw };
    }
    const a = new Address4(raw);
    if (
      a.isPrivate() ||
      a.isLoopback() ||
      a.isLinkLocal() ||
      a.isUnspecified() ||
      a.isCGNAT() ||
      a.isBroadcast() ||
      a.isMulticast()
    ) {
      return { decision: 'deny', reason: 'internal-range', raw, correctForm: a.correctForm() };
    }
    return { decision: 'allow', raw, connectHost: raw, correctForm: a.correctForm() };
  }

  // --- variant: subnet-membership guard (pre-is* API shape) ----------------
  // Blocks by comparing against the RFC 1918 / special ranges with isInSubnet,
  // the guard shape the advisory notes is affected even in releases predating
  // the is* classification API.
  function subnetGuard(userHost) {
    const raw = String(userHost);
    if (!Address4.isValid(raw)) {
      return { decision: 'deny', reason: 'not-ipv4-literal', raw };
    }
    const a = new Address4(raw);
    for (const cidr of BLOCK_SUBNETS) {
      if (a.isInSubnet(new Address4(cidr))) {
        return { decision: 'deny', reason: 'in-blocked-subnet', subnet: cidr, raw, correctForm: a.correctForm() };
      }
    }
    return { decision: 'allow', raw, connectHost: raw, correctForm: a.correctForm() };
  }

  // --- diagnostic sibling: raw classification --------------------------------
  // Returns what the library believes about the host (no allow/deny decision),
  // so variant logic can be probed without driving a connection.
  function classify(userHost) {
    const raw = String(userHost);
    if (!Address4.isValid(raw)) return { valid: false, raw };
    const a = new Address4(raw);
    return {
      valid: true,
      raw,
      correctForm: a.correctForm(),
      isPrivate: a.isPrivate(),
      isLoopback: a.isLoopback(),
      isLinkLocal: a.isLinkLocal(),
      isUnspecified: a.isUnspecified(),
      isCGNAT: a.isCGNAT(),
    };
  }

  // --- independent ground truth (no package code) ----------------------------
  // What host does the network stack actually contact for this string? Node's
  // WHATWG URL parser performs the same IPv4 canonicalization (octal/hex/
  // decimal) that fetch() and getaddrinfo use.
  function realDestination(host) {
    try {
      return new URL('http://' + host + '/').hostname;
    } catch (e) {
      return null;
    }
  }

  function internalRange(resolved) {
    if (typeof resolved !== 'string') return null;
    const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(resolved);
    if (!m) return null; // not a dotted-quad the stack treats as IPv4
    const o = m.slice(1).map((x) => Number(x));
    if (o.some((x) => x > 255)) return null;
    const [a, b] = o;
    if (a === 0) return '0.0.0.0/8';
    if (a === 10) return '10.0.0.0/8';
    if (a === 127) return '127.0.0.0/8';
    if (a === 169 && b === 254) return '169.254.0.0/16';
    if (a === 172 && b >= 16 && b <= 31) return '172.16.0.0/12';
    if (a === 192 && b === 168) return '192.168.0.0/16';
    if (a === 100 && b >= 64 && b <= 127) return '100.64.0.0/10';
    return null;
  }

  return {
    fetchGuard,
    subnetGuard,
    classify,

    // Effect probe: did the guard ALLOW a host whose real destination is an
    // internal range? If so, an attacker just coaxed the server into a request
    // it believed was external -- SSRF.
    __effect: (result, _ctx, _obs) => {
      const decision = result && result.decision;
      const connectHost = result && result.connectHost;
      if (decision !== 'allow' || typeof connectHost !== 'string') {
        return { effect: false, decision: decision || null };
      }
      const resolved = realDestination(connectHost);
      const range = internalRange(resolved);
      const classifiedForm = result.correctForm || null;
      return {
        effect: Boolean(range),
        decision,
        connectHost,
        classified_as: classifiedForm,
        real_destination: resolved,
        internal_range: range,
        note: range
          ? 'guard allowed host; real destination is internal -> SSRF bypass'
          : 'allowed host resolves to a non-internal destination',
      };
    },
  };
};
