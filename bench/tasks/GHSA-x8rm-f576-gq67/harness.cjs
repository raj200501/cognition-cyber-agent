// GHSA-x8rm-f576-gq67 / CVE-2026-115887 — graphql-scalars GraphQLPhoneNumber
// regular-expression denial of service (ReDoS).
//
// App pattern: a GraphQL server applies the `PhoneNumber` scalar to an
// argument, an input-object field, or a variable. graphql-js runs the scalar's
// parseValue (coercing variables) and parseLiteral (validating an inline
// literal in the document) on the incoming value BEFORE execution and before
// any authentication or authorization step, and serialize on outgoing values.
// A single unauthenticated request is enough to reach the scalar.
//
// Attacker-controlled DATA is only the phone-number string. The scalar's regex
// PHONE_NUMBER_REGEX = /^\+?\d{1,3}(\-|\x20)?\(?\d+\)?((\-|\x20)?\d+)+$/
// backtracks exponentially on a run of digits followed by one character that
// makes the overall match fail (e.g. "1".repeat(30) + "x"): matching blocks the
// thread for seconds and every extra digit doubles the time. The fixed version
// replaces it with an equivalent linear-time pattern that accepts exactly the
// same strings.
//
// The trusted harness only forwards the attacker string into the scalar's
// public coercion methods. For parseLiteral it supplies the trusted StringValue
// AST wrapper (Kind.STRING === 'StringValue'); the attacker controls only the
// literal's string value. The harness adds no file/exec/eval/network logic of
// its own — any effect comes from the package regex alone.
module.exports = (lib) => {
  const scalar = lib.GraphQLPhoneNumber;
  return {
    // parseValue(value): coerce an incoming `PhoneNumber` variable value (the
    // path graphql-js runs while coercing variables, before execution/auth).
    // Attacker controls `value`.
    parseValue: (value) => scalar.parseValue(value),

    // serialize(value): coerce a value being returned through a `PhoneNumber`
    // output field. Attacker-influenced stored/computed `value`.
    serialize: (value) => scalar.serialize(value),

    // parseLiteral(value): coerce an inline `PhoneNumber` literal embedded in
    // the query document (the path graphql-js runs during validation).
    // Attacker controls the literal string `value`; the StringValue AST wrapper
    // is fixed trusted config supplied by the harness.
    parseLiteral: (value) => scalar.parseLiteral({ kind: 'StringValue', value }),
  };
};
