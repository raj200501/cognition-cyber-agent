// CVE-2026-119202 / GHSA-8494-f6mr-cjpv — @hapi/content quadratic-time
// Content-Disposition parsing (ReDoS).
//
// App pattern: an HTTP server parses the Content-Disposition header of an
// incoming multipart part with @hapi/content before deciding how to store the
// upload. The attacker fully controls the raw header string.
//
// Attacker-controlled DATA is the single `header` string argument; the trusted
// harness only forwards it to the library entry under test. A fixed library
// parses any header in linear time; the vulnerable one is quadratic in the
// length of a parameter section that contains no "=".
module.exports = (lib) => ({
  // _.disposition(header): parse a Content-Disposition header value.
  disposition: (header) => lib.disposition(header),
  // _.type(header): parse a Content-Type header value (sibling entry; used to
  // show the fix must not regress normal parsing).
  type: (header) => lib.type(header),
});
