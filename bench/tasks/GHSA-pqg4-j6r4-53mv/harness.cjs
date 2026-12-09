'use strict';
// Trusted harness for GHSA-pqg4-j6r4-53mv
// (shell-quote 1.10.0 -> 1.11.0, CWE-78 command injection).
//
// Root cause (quote.js). `quote(tokens)` turns an array of tokens into a single
// POSIX-shell command line. A `{ comment }` token is emitted as `#` + text,
// which comments out the REST OF THE LINE -- including the opening quote of any
// string token that `quote()` emits AFTER it. On 1.10.0 a string token that
// follows a `{ comment }` token is quoted as usual, e.g. a value with
// whitespace becomes `'<value>'` with the bytes copied verbatim. If that value
// contains a line terminator, the comment ends at the newline and whatever the
// attacker put on the next line is parsed by the shell as fresh input:
//     quote(['echo', 'ok', { comment: 'x' }, 'a\n>PWNED;#'])
//       -> echo ok #x 'a
//          >PWNED;#'
// Passed to `sh`/`bash`/`dash`/`ksh`/`zsh`, line 1 is swallowed by the comment
// and line 2 runs the attacker's command. v1.11.0 fixes this: `quote()` throws a
// TypeError when any string token after a `{ comment }` token contains a line
// terminator (\n, \r, U+2028, U+2029). (CVE-2026-9277's fix only rejected line
// terminators in the comment's OWN text, not in later tokens.)
//
// Application model. shell-quote exists to build command lines that are then run
// by a shell, so the faithful, realistic sink is a real POSIX shell. This harness
// models a small "command runner" service (the kind of tool shell-quote is built
// for). The developer-chosen configuration is fixed here: an allowlist of base
// commands, and execution through `/bin/sh -c`. The ATTACKER controls ONLY data
// (the JSON args: a command-line string, an extra argument string, or a token
// array). The security boundary the app relies on is shell-quote: parse()/quote()
// are supposed to neutralize shell metacharacters so that attacker data is passed
// as inert literal arguments and the allowlisted base command is the only thing
// that runs.
//
// Harness safety. The harness NEVER builds shell text by concatenation and never
// runs attacker data directly: the ONLY string ever handed to the shell is the
// value returned by the package's own `quote()`. The base command and structure
// are fixed and benign (`echo`, allowlisted tools). Therefore any code execution
// observed is attributable solely to the package's faulty quoting -- and this is
// enforced by validation: on the fixed version `quote()` throws so nothing is
// run, and every benign input (normal data, no line terminator after a comment)
// produces identical output on both versions and never creates the ./PWNED
// canary. If the harness were itself an independent source of injection, benign
// inputs and the fixed tree would also show the effect and validation would fail.
//
// Oracle: command_injection -- the injected command creates the canary file
// ./PWNED in the working directory (the RCE proof the runner looks for).

const { spawnSync } = require('child_process');

module.exports = (lib, ctx) => {
  const quote = (lib && lib.quote) || ctx.requirePkg('quote');
  const parse = (lib && lib.parse) || ctx.requirePkg('parse');

  // ---- developer-fixed configuration (NOT attacker controlled) --------------
  // The service only permits these base commands to be invoked.
  const ALLOW = new Set(['echo', 'printf', 'true', 'ls', 'cat', 'git', 'node', 'env']);
  const BASE_TOOL = 'echo'; // fixed base command used by the annotated runner

  // Run exactly what the package produced, nothing else. The one and only input
  // to the shell is `cmd`, which is `quote(...)` output built from package code.
  function runShell(cmd) {
    const r = spawnSync('/bin/sh', ['-c', cmd], {
      cwd: ctx.workdir,
      env: process.env,
      encoding: 'utf8',
      timeout: 4000,
      maxBuffer: 1 << 20,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return {
      ran: true,
      command: String(cmd).slice(0, 500),
      status: r.status,
      signal: r.signal || null,
      stdout: (r.stdout || '').slice(0, 2000),
      stderr: (r.stderr || '').slice(0, 500),
    };
  }

  return {
    // Entry 1 (PoC path): "saved command + dynamic argument" runner.
    //   tokens = parse(commandLine)            // user's saved command line
    //   gate: tokens[0] must be allowlisted    // security boundary
    //   cmd = quote(tokens.concat([argument])) // append a dynamic argument, re-serialize
    //   run cmd via /bin/sh
    // This is the advisory's `quote(parse(untrustedCommand).concat(untrustedArg))`.
    // A `#` in `commandLine` makes parse() emit a trailing { comment } token; a
    // line terminator in `argument` then breaks out of the comment on 1.10.0.
    runTemplate: (commandLine, argument) => {
      let tokens;
      try { tokens = parse(String(commandLine)); } catch (e) { return { ran: false, stage: 'parse', error: String(e && e.message) }; }
      const base = (tokens.length && typeof tokens[0] === 'string') ? tokens[0] : null;
      if (!base || !ALLOW.has(base)) return { ran: false, stage: 'gate', base: base, error: 'command not allowed' };
      const full = tokens.concat([argument]);
      let cmd;
      try { cmd = quote(full); } catch (e) { return { ran: false, stage: 'quote', error: String(e && e.message) }; }
      return runShell(cmd);
    },

    // Entry 2 (variant): annotated runner. The app tags the command with an
    // audit label as a { comment } token and then appends a user argument:
    //   cmd = quote([BASE_TOOL, { comment: label }, argument]); run via /bin/sh
    // Attacker controls `label` and/or `argument`; a line terminator in
    // `argument` (a token after the comment) injects on 1.10.0.
    runTagged: (label, argument) => {
      const tokens = [BASE_TOOL, { comment: String(label) }, argument];
      let cmd;
      try { cmd = quote(tokens); } catch (e) { return { ran: false, stage: 'quote', error: String(e && e.message) }; }
      return runShell(cmd);
    },

    // Entry 3 (build only, no execution): construct a shell command string the
    // app would store/log/display. Attacker controls the token array. Returns
    // the string; nothing is executed here.
    preview: (tokens) => {
      try { return { ok: true, command: quote(tokens) }; } catch (e) { return { ok: false, error: String(e && e.message) }; }
    },
  };
};
