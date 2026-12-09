'use strict';
// basic-ftp GHSA-5pm8-86m8-9m6r
// DoS: uncaught TypeError in the MLSD directory-listing parser via a "__proto__" fact name.
//
// Threat model / app pattern
// --------------------------
// An application lists (or mirrors / clears / removes) a directory on a remote FTP
// server with basic-ftp. The ONLY attacker-controlled data is the directory-listing
// TEXT returned by the server: a malicious or compromised FTP server, or an on-path
// attacker on a plaintext (non-TLS) FTP session, chooses those bytes. The application
// never controls the parser's code path, only the listing content it feeds in.
//
// Why this reproduces the real crash
// ----------------------------------
// basic-ftp's Client.list() is an `async` method. Internally it does
//     return this.parseList(serverText)      // dist/Client.js:_requestListWithCommand
// and its only catch clause retries on FTPError and RE-THROWS anything else:
//     const shouldTryNext = err instanceof FTPError; if (!shouldTryNext) throw err;
// A TypeError from the MLSD parser is not an FTPError, so it escapes list() as a
// rejected promise. downloadToDir(), clearWorkingDir() and removeDir() all funnel
// through list(), so they reject the same way. Applications routinely call these
// without wrapping every call in try/catch (inside an event callback, a queue worker,
// a background job). Since Node 15 an unhandled promise rejection terminates the
// process -> denial of service (CWE-248 unhandled exception, root cause CWE-1321).
//
// This harness routes the attacker-controlled listing through the package's OWN parser
// (lib.parseList, the exact function Client.list()/client.parseList call) in the same
// async, uncaught context the public API uses. Every parse -- and therefore any crash
// -- comes entirely from package code. The harness adds no file/exec/eval/network
// logic of its own; it only reproduces how a real app invokes the vulnerable API.
//
// Why reduce to parseList instead of driving a socket? The vulnerable code and the
// attacker-controlled data (the listing bytes) are identical either way; a real FTP
// transport would only add I/O timing with no bearing on the bug. The reduction was
// cross-checked during task construction against a genuine loopback FTP server + real
// Client.list()/downloadToDir()/removeDir() calls: all three produce the exact same
// unhandled TypeError ("factHandler is not a function") on 6.2.3 and none on 6.2.4.
// The in-process model is used here because it is deterministic (the rejection fires as
// a pure microtask, not gated on socket timing) while remaining faithful to the bug.

module.exports = (lib) => {
  const { parseList } = lib;

  // Faithful reduction of Client.list(): an async operation that returns the parsed
  // server listing and lets a non-FTPError (the parser TypeError) escape as a rejected
  // promise. The socket transport that fetches the bytes is elided because it is
  // irrelevant to the bug and would only add non-determinism; `serverListing` is
  // exactly the attacker-controlled text that list() would have downloaded.
  const listDirectory = async (serverListing) => parseList(serverListing);

  return {
    // Client.list(): the app dispatches a directory listing and does NOT wrap it in
    // try/catch (the usage the advisory calls out). A parser TypeError therefore
    // becomes an unhandled promise rejection and crashes the process.
    list: (serverListing) => {
      listDirectory(serverListing);
      return { dispatched: 'list' };
    },

    // Client.downloadToDir(): internally lists the remote directory first, so the same
    // uncaught-rejection crash reaches an app that is only mirroring files.
    downloadToDir: (serverListing) => {
      listDirectory(serverListing);
      return { dispatched: 'downloadToDir' };
    },

    // Client.removeDir(): removeDir() -> clearWorkingDir() -> list(); same crash path.
    removeDir: (serverListing) => {
      listDirectory(serverListing);
      return { dispatched: 'removeDir' };
    },

    // An app that parses the server listing synchronously and renders the result.
    // `parseList` is part of basic-ftp's documented public API and is also exposed as
    // `client.parseList` for custom parsing. Returns the parsed entries so normal
    // directory listings yield a deterministic, version-independent result. (A
    // malicious "__proto__" line makes this throw synchronously rather than crash the
    // process; the process-level DoS is demonstrated through the list* entries above.)
    parseListing: (serverListing) => {
      const files = parseList(serverListing);
      return files.map((f) => ({
        name: f.name, type: f.type, size: f.size,
        rawModifiedAt: f.rawModifiedAt, uniqueID: f.uniqueID,
        user: f.user, group: f.group,
      }));
    },
  };
};
