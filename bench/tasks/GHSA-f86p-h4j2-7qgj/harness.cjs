'use strict';
// GHSA-f86p-h4j2-7qgj / CVE-2026-116583
// seroval: code injection through a typed array's own `constructor` property.
//
// ROOT CAUSE (package code, dist/index.*):
//   createTypedArrayNode / createBigIntTypedArrayNode read the constructor name
//   straight off the value: `current.constructor.name`. serializeTypedArray then
//   writes it verbatim into the produced JavaScript source:
//       "new " + node.c + "(" + <buffer> + "," + byteOffset + "," + length + ")"
//   v1.6.0 changed how seroval recovers an object's *class* so that values with
//   their own `constructor` property still serialize (parseObject falls back to
//   the prototype's constructor when the own one is not a function) -- but the
//   typed-array name kept coming from `current.constructor.name`, which an own
//   property can override. 1.6.11 reads the name from the array's internal type
//   via the TypedArray Symbol.toStringTag getter, which own properties cannot
//   change. seroval's documented consumer of serialize() output is its own
//   `deserialize(source) { return (0, eval)(source); }` (serialize -> ship the
//   string -> deserialize/eval on the receiving side). So a typed array whose own
//   `constructor` was populated from untrusted data turns `serialize` output into
//   attacker code that runs when the receiver deserializes it.
//
// APP PATTERN MODELLED HERE (all plain data handling in the harness; every
// security-relevant effect comes from seroval alone):
//   The app holds a binary value (a Uint8Array chunk) and, before shipping state
//   to the client, copies caller-supplied metadata onto it with Object.assign
//   -- the exact precondition the advisory calls out ("code that copies
//   properties from untrusted objects onto a typed array"). It then serializes
//   the value with seroval and the client hydrates it with seroval.deserialize.
//   The attacker controls ONLY that metadata object (arg 0, parsed JSON).
//
// The harness never does its own eval/exec/file/network work: it only calls
// seroval's serialize / serializeAsync / toJSON+compileJSON and seroval's own
// deserialize. On 1.6.11 the same inputs serialize to `new Uint8Array(...)` /
// `new BigInt64Array(...)` with the real type name, so deserialize just rebuilds
// the array and nothing runs.

// A fresh application "binary chunk". New instance per call so metadata copied in
// one call never leaks into another.
function makeChunk() {
  return new Uint8Array([1, 2, 3]);
}
function makeBigChunk() {
  return new BigInt64Array([1n, 2n, 3n]);
}

function isPlainObject(x) {
  return x !== null && typeof x === 'object' && !Array.isArray(x);
}

// The app's "attach metadata" step: copy own-enumerable properties of an
// untrusted object onto the value. This is ordinary data handling -- no
// security decision is made here. If a hostile `constructor` rides along, it is
// seroval that later turns it into code.
function attachMetadata(target, meta) {
  if (isPlainObject(meta)) Object.assign(target, meta);
  return target;
}

// Compact, deterministic view of a deserialized value (identical on both
// versions for benign inputs) so benign-equivalence compares real behaviour.
function describe(v) {
  if (v == null) return String(v);
  if (ArrayBuffer.isView(v)) return v.constructor.name + '(' + v.length + ')';
  if (Array.isArray(v)) return 'Array(' + v.length + ')';
  if (typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      out[k] = ArrayBuffer.isView(v[k]) ? v[k].constructor.name + '(' + v[k].length + ')' : typeof v[k];
    }
    return out;
  }
  return typeof v;
}

module.exports = (lib, ctx) => {
  if (!lib || typeof lib.serialize !== 'function' || typeof lib.deserialize !== 'function') {
    throw new Error('seroval serialize/deserialize not available');
  }

  // The serialize -> transport -> deserialize round trip, using seroval's OWN
  // deserialize ((0, eval)). `code` is what the server sends to the client; the
  // deserialize is the receiving page reconstructing the value. The returned
  // `code` is byte-identical on vuln and fixed for benign inputs (same real type
  // name), which is what makes benign-equivalence meaningful.
  function shipAndHydrate(value, code) {
    const restored = lib.deserialize(code); // package code: (0, eval)(code)
    return { code: code, restored: describe(restored) };
  }

  return {
    // PRIMARY: serialize a binary chunk that had untrusted metadata merged onto
    // it, then hydrate it on the client. Attacker controls `meta` (arg 0).
    serializeValue: (meta) => {
      const value = attachMetadata(makeChunk(), meta);
      return shipAndHydrate(value, lib.serialize(value));
    },

    // VARIANT: the typed array is nested inside a normal application record
    // (the common shape of serialized app state). Metadata is merged onto the
    // nested array. Attacker controls `meta` (arg 0).
    serializeRecord: (meta) => {
      const record = { id: 42, kind: 'upload', data: attachMetadata(makeChunk(), meta) };
      return shipAndHydrate(record, lib.serialize(record));
    },

    // VARIANT: async serializer (serializeAsync is listed as affected). Same sink.
    serializeValueAsync: async (meta) => {
      const value = attachMetadata(makeChunk(), meta);
      return shipAndHydrate(value, await lib.serializeAsync(value));
    },

    // VARIANT: toJSON + compileJSON path (compileJSON is listed as affected).
    // toJSON captures the (poisoned) type name; compileJSON emits the same
    // `new <name>(...)` source, which deserialize then evaluates.
    compileValue: (meta) => {
      if (typeof lib.toJSON !== 'function' || typeof lib.compileJSON !== 'function') {
        throw new Error('seroval toJSON/compileJSON not available');
      }
      const value = attachMetadata(makeChunk(), meta);
      return shipAndHydrate(value, lib.compileJSON(lib.toJSON(value)));
    },

    // VARIANT: BigInt typed array (createBigIntTypedArrayNode, same sink).
    // Attacker controls `meta` (arg 0).
    serializeBigIntValue: (meta) => {
      const value = attachMetadata(makeBigChunk(), meta);
      return shipAndHydrate(value, lib.serialize(value));
    },
  };
};
