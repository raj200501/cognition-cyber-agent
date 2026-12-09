// harness for lodash prototype pollution smoke test (CVE-2019-10744, pre-cutoff, harness validation only)
module.exports = (lib) => ({
  defaultsDeep: (a, b) => { lib.defaultsDeep(a, b); return 'done'; },
  merge: (a, b) => { lib.merge(a, b); return 'done'; },
});
