// GHSA-pm4m-ph32-ghv5 / CVE-2026-73643 — js-yaml exponential parsing time in
// flow collections leads to denial of service (CWE-407, algorithmic complexity).
//
// App pattern: a service parses an untrusted YAML document with js-yaml, the
// way a config/manifest/webhook endpoint would (e.g. loading a request body or
// an uploaded file). The attacker controls ONLY the YAML text passed to the
// parser; the schema/options are trusted configuration fixed by the developer.
//
// Bug: in the vulnerable parser, when an entry of a flow collection turns out
// to be a `key: value` pair, `readFlowCollection` rewinds (`restoreState`) and
// re-parses that entry a second time as the key. If the key is itself a nested
// flow collection of the same shape, every level is parsed twice, so the work
// is O(2^n) in the nesting depth. A payload well under 200 bytes
//     '[ '.repeat(n) + '1' + ' ]: 0'.repeat(n)
// hangs the single Node thread for seconds-to-minutes at n ~= 26-40, even with
// the default maxDepth of 100 and the default schema. The fix replaces the
// rewind-and-reparse with `insertFlowPairMappingEvent` (it splices the mapping
// event into the already-emitted event stream), making parsing linear while
// producing the same result for valid input.
//
// The trusted harness only forwards the attacker-controlled string into the
// package's public parse APIs. It adds no file/exec/eval/network logic of its
// own and chooses only developer-side configuration (schema). Any effect — here,
// unbounded CPU time — comes entirely from js-yaml's parser.
module.exports = (lib) => {
  return {
    // load(doc): parse a single untrusted YAML document with default options
    // and the default schema (the exact path the advisory PoC uses). Attacker
    // controls `doc`.
    load: (doc) => lib.load(doc),

    // loadAll(doc): parse an untrusted multi-document YAML stream (the advisory
    // names loadAll alongside load). With no iterator this returns the array of
    // parsed documents the app would hand back. Attacker controls `doc`.
    loadAll: (doc) => lib.loadAll(doc),

    // loadJson(doc): same parse but restricted to the JSON schema — a hardening
    // option a cautious app might choose for untrusted input. The DoS is in the
    // parser (event generation) and is reached before schema construction, so
    // this stricter configuration does not help. Attacker controls `doc`; the
    // schema is trusted config supplied by the harness.
    loadJson: (doc) => lib.load(doc, { schema: lib.JSON_SCHEMA }),
  };
};
