'use strict';
// Trusted harness for GHSA-8cw4-87c7-c6xx (csv-parse prototype replacement).
//
// App pattern: a service ingests an attacker-supplied CSV upload and turns each
// row into an object keyed by the file's own header line (`columns: true`).
// Some endpoints also fold repeated headers into arrays
// (`group_columns_by_name: true`). The developer chooses the options; the
// ATTACKER controls ONLY the CSV text (the bytes of the uploaded file), which
// is the single string argument to every entry below.
//
// Observed effect: PROTOTYPE REPLACEMENT of a parsed record object. A normal
// record is a plain `{}` whose prototype is Object.prototype; the vulnerability
// lets a crafted header drive an assignment to the record's `__proto__`, firing
// the `__proto__` setter and swapping the record's [[Prototype]] for
// attacker-controlled data. The standard prototype_pollution oracle only
// inspects GLOBAL builtin prototypes; a per-object [[Prototype]] swap is
// invisible to it, so the effect is observed via __effect() on the live parsed
// records. The harness itself does no file/exec/eval/network work: every effect
// comes from csv-parse.
module.exports = (lib, ctx) => {
  const { parse: parseSync } = ctx.requirePkg('dist/cjs/sync.cjs');
  const parseCb = (lib && lib.parse) || ctx.requirePkg('dist/cjs/index.cjs').parse;

  // Live records from the most recent entry call (for prototype inspection).
  let lastRecords = null;

  const runSync = (csv, opts) => {
    lastRecords = null;
    const records = parseSync(csv, opts);
    lastRecords = records;
    return records;
  };

  const runAsync = (csv, opts) =>
    new Promise((resolve, reject) => {
      lastRecords = null;
      parseCb(csv, opts, (err, records) => {
        if (err) return reject(err);
        lastRecords = records;
        resolve(records);
      });
    });

  return {
    // Vulnerable configuration per the advisory: header-derived columns with
    // duplicate grouping enabled.
    parse: (csv) => runSync(csv, { columns: true, group_columns_by_name: true }),

    // Realistic variant a developer might enable (type casting + trimming) on
    // top of the same vulnerable option combination.
    parseCast: (csv) =>
      runSync(csv, { columns: true, group_columns_by_name: true, cast: true, trim: true }),

    // Same vulnerable configuration through the asynchronous (callback) API.
    parseAsync: (csv) => runAsync(csv, { columns: true, group_columns_by_name: true }),

    // Sibling: header-derived columns WITHOUT grouping (the common default). Not
    // vulnerable, included so benign traffic and the safe configuration are
    // represented.
    parseColumns: (csv) => runSync(csv, { columns: true }),

    // Sibling: columns disabled, each row stays an array. No object keying at
    // all, so the sink is never reached.
    parseArrays: (csv) => runSync(csv, {}),

    // Effect probe: did csv-parse replace a parsed record's [[Prototype]]?
    // A normal record is a plain `{}` whose prototype is Object.prototype; the
    // bug swaps that prototype for an attacker-controlled array.
    __effect: (result, _ctx, _obs) => {
      const ObjProto = Object.prototype;
      const recs = Array.isArray(lastRecords)
        ? lastRecords
        : lastRecords != null && typeof lastRecords === 'object'
          ? Object.values(lastRecords)
          : [];
      const polluted = [];
      for (let i = 0; i < recs.length; i++) {
        const r = recs[i];
        // A record in columns mode is built as a plain `{}` (prototype
        // Object.prototype). Array rows (columns disabled) legitimately carry
        // Array.prototype, so skip them: the proto-swap attack targets the
        // plain record object, which stays a non-array even after the swap
        // (Array.isArray reflects creation, not the mutated prototype).
        if (r === null || typeof r !== 'object' || Array.isArray(r)) continue;
        let proto;
        try {
          proto = Object.getPrototypeOf(r);
        } catch (e) {
          continue;
        }
        if (proto !== ObjProto) {
          // The record no longer inherits from Object.prototype: its prototype
          // was replaced. Surface a sample of the attacker data now reachable
          // through the record's prototype chain.
          let attackerData;
          try {
            attackerData = Array.isArray(proto)
              ? proto.filter((x) => typeof x === 'string').slice(0, 5)
              : proto === null
                ? null
                : Object.keys(proto).slice(0, 5);
          } catch (e) {
            attackerData = '<unreadable>';
          }
          polluted.push({
            index: i,
            proto_is_array: Array.isArray(proto),
            proto_is_null: proto === null,
            attacker_data: attackerData,
          });
        }
      }
      return {
        effect: polluted.length > 0,
        records_with_replaced_prototype: polluted.length,
        detail: polluted.slice(0, 3),
      };
    },
  };
};
