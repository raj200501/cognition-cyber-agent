"""Trusted harness for GHSA-mf5v-w3w3-f6cg.

opentelemetry-api <= 1.45.1: quadratic-time (ReDoS) parsing of a crafted
`traceparent` value in `TraceContextTextMapPropagator.extract()`.

Realistic app
-------------
A server extracts W3C Trace Context from an incoming request's carrier with the
standard propagator -- exactly what OpenTelemetry instrumentation runs on every
inbound request before the handler:

    prop = TraceContextTextMapPropagator()
    ctx = prop.extract(carrier)          # carrier["traceparent"] is untrusted

The carrier may be HTTP headers, or (per the advisory) a JSON object such as an
MCP request's `params._meta`, where a JSON-escaped "\\n" decodes to a real
newline character -- the exact byte that drives the backtracking. Conforming
HTTP header values cannot contain embedded newlines, but a traceparent carried
inside a JSON body is not constrained that way.

Attacker model
--------------
The attacker controls ONLY the trace-context values carried in the request
(the `traceparent` string, and optionally `tracestate`). The propagator, the
getter and the carrier wiring are fixed here by the trusted application.

Root cause (tracecontext.py, vulnerable version):

    _TRACEPARENT_HEADER_FORMAT =
        "^[ \\t]*([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})"
        "(-.*)?[ \\t]*$"

After a valid trace-context prefix, the optional group `(-.*)?` and the
trailing `[ \\t]*$` both range over the same whitespace run. A value shaped
like `<valid-prefix>-<N spaces>\\n<x>` makes `.*` consume the N spaces, then on
every backtrack `[ \\t]*` re-scans a prefix of that run while `$` keeps failing
(the embedded newline is not the end of the string), so the match attempt does
O(N^2) work. The fix caps the header at 512 characters before matching and
rewrites the expression to `(?:(-.*)|[ \\t]*)$` so the two alternatives no
longer overlap.

The harness performs no regex / file / exec / network logic of its own: the
only work the oracle measures is opentelemetry's `extract()` running on the
data the attacker supplies.
"""


def entries(lib, ctx):
    from opentelemetry import trace
    from opentelemetry.trace.propagation.tracecontext import (
        TraceContextTextMapPropagator,
    )

    prop = TraceContextTextMapPropagator()

    def _summary(context):
        """Deterministic, version-independent view of what extract() produced:
        the recovered span identity (all-zero when nothing valid was parsed).
        The tracecontext parsing differs between the two trees only in time
        complexity, so for every non-pathological input this summary is
        byte-identical on the vulnerable and fixed versions."""
        sc = trace.get_current_span(context).get_span_context()
        return {
            "trace_id": trace.format_trace_id(sc.trace_id),
            "span_id": trace.format_span_id(sc.span_id),
            "is_remote": bool(sc.is_remote),
            "trace_flags": int(sc.trace_flags),
            "has_tracestate": bool(sc.trace_state),
        }

    def extract(traceparent):
        """Generic single-value carrier (e.g. an HTTP-header map): the app
        extracts trace context from {"traceparent": <untrusted>}. This is the
        vulnerable call; `traceparent` (arg 0) is attacker-controlled."""
        return _summary(prop.extract({"traceparent": traceparent}))

    def extract_full(traceparent, tracestate=None):
        """Fuller W3C carrier: a real app reads both `traceparent` and
        `tracestate` from the same carrier. Both strings are attacker-
        controlled (args 0 and 1); `tracestate` is omitted when None."""
        carrier = {"traceparent": traceparent}
        if tracestate is not None:
            carrier["tracestate"] = tracestate
        return _summary(prop.extract(carrier))

    def extract_meta(meta):
        """MCP integration path from the advisory: the app extracts trace
        context from a request's JSON `params._meta` mapping. The attacker
        controls that mapping (arg 0, a JSON object); a JSON-escaped newline in
        its `traceparent` value is a real newline by the time extract() sees
        it."""
        if not isinstance(meta, dict):
            meta = {}
        return _summary(prop.extract(meta))

    return {
        "extract": extract,
        "extract_full": extract_full,
        "extract_meta": extract_meta,
    }
