'use strict';
// Trusted harness for GHSA-79qf-vqgc-7xx3 / CVE-2026-63667
// (@apostrophecms/import-export 3.6.1 -> 3.6.2, CWE-22, "zip slip" family).
//
// WHAT THE PACKAGE DOES
// ---------------------
// `@apostrophecms/import-export` lets a contributor upload a `.tar.gz` export
// archive and re-import its documents and attachments. The gzip format module
// (`lib/formats/gzip.js`, method `input(filepath)`) extracts the archive and
// then, for every record in the archive's `aposAttachments.json`, reconstructs
// the attachment's ON-DISK SOURCE PATH by concatenating attacker-controlled
// fields:
//     file.path = path.join(attachmentFilesPath,
//                           `${attachment._id}-${attachment.name}.${attachment.extension}`)
// That `file.path` is then handed to the trusted importer
// (`insertOrUpdateAttachment` -> `apos.attachment.insert` -> uploadfs.copyIn),
// which COPIES the referenced file into the public uploads directory, where
// `express.static` serves it with no authentication.
//
// THE BUG
// -------
// 3.6.1 applies a zip-slip guard to TAR ENTRY NAMES during extraction only
// (`gzip.js` extract(): `if (name.includes('../')) ...`). It never validates the
// SECOND path above, which is built AFTER extraction from the JSON `name` /
// `extension` / `_id` fields. A `../` sequence in `name` makes `input()` hand
// back a `file.path` that resolves OUTSIDE the extraction `attachments/`
// directory, i.e. at an arbitrary host file -> arbitrary file read + disclosure
// over the public uploads URL. 3.6.2 adds exactly this missing check and makes
// `input()` throw ("Invalid attachment path in import archive: ...") for any
// reconstructed path that escapes `attachmentFilesPath`.
//
// WHY THIS SHAPE OF HARNESS
// -------------------------
// The actual read/copy/serve sink lives in CORE Apostrophe + uploadfs +
// express, which need MongoDB and a full app and cannot run here. But the whole
// of the vulnerability that THIS package owns -- and the entire 3.6.2 patch --
// is `gzip.input()` reconstructing (or refusing to reconstruct) an attachment
// source path that escapes the extraction directory. So the harness drives the
// REAL `gzip.input()` on an attacker-controlled archive and observes its REAL
// output: whether it returns an attachment whose reconstructed `file.path`
// escapes the extraction `attachments/` directory (a genuine arbitrary-file
// read primitive the trusted importer would then copy to the public uploads
// dir and serve) or -- on the patched tree -- refuses with an error.
//
// The attacker controls ONLY DATA: the JSON arrays that become the archive's
// `aposAttachments.json` (and `aposDocs.json`). The harness only MATERIALIZES
// that data into the archive/export layout the module expects (input setup,
// written under ctx.tmpDir) and then calls package code. It performs no file
// read/exec/eval/network of its own; every path decision is made by
// `gzip.input()`. The canary secret lives at ctx.secretPath, OUTSIDE both the
// served public root (ctx.publicDir) and the module's extraction directory.
module.exports = (lib, ctx) => {
  const path = require('node:path');
  const fs = require('node:fs');
  const fsp = require('node:fs/promises');
  const zlib = require('node:zlib');
  const stream = require('node:stream');

  // The vulnerable component named in the advisory and changed by the 3.6.2
  // patch. Loaded straight from the package so every extraction / parse / path
  // reconstruction is performed by package code (no Apostrophe app required).
  const gzip = ctx.requirePkg('lib/formats/gzip');
  // tar-stream is a runtime dependency of the package; use it to assemble the
  // attacker's upload archive (pure input construction, like a browser would).
  const tar = ctx.requirePkg('node_modules/tar-stream');

  // ---- records from the most recent import call, read by __effect ----------
  let lastCall = null;

  const asArray = (v) => (Array.isArray(v) ? v : v == null ? [] : [ v ]);
  const jsonify = (v) => JSON.stringify(v === undefined ? null : v);

  // Serialize the module's real output into a TREE-INDEPENDENT view (no
  // absolute, per-run paths) so benign imports compare identically across the
  // vulnerable and patched trees. `rel` is the path of the reconstructed source
  // relative to the extraction `attachments/` dir -- a normal filename for a
  // legitimate attachment, a `../`-prefixed escape for a traversal.
  function analyze(info) {
    const base = path.resolve(path.join(info.exportPath, 'attachments'));
    const baseSep = base + path.sep;
    const items = asArray(info.attachmentsInfo).map((a) => {
      const abs = path.resolve(a.file.path);
      const escapes = abs !== base && !abs.startsWith(baseSep);
      return {
        _id: a.attachment && a.attachment._id,
        name: a.file.name,
        rel: path.relative(base, abs),
        escapes,
        abs, // kept only for __effect; stripped from the returned result below
      };
    });
    lastCall = { base, items, error: null };
    return {
      ok: true,
      count: items.length,
      attachments: items.map(({ abs, ...rest }) => rest),
    };
  }

  function failed(err) {
    lastCall = { base: null, items: [], error: String(err && err.message || err) };
    return { ok: false, error: lastCall.error, attachments: [] };
  }

  // Write the extracted export layout (aposDocs.json, aposAttachments.json and
  // an attachments/ dir holding one legitimate payload) into `dir`.
  async function writeExport(dir, attachments, docs) {
    await fsp.mkdir(path.join(dir, 'attachments'), { recursive: true });
    await fsp.writeFile(path.join(dir, 'aposDocs.json'), jsonify(docs));
    await fsp.writeFile(path.join(dir, 'aposAttachments.json'), jsonify(attachments));
    // A real, in-bounds payload so legitimate imports find their file.
    await fsp.writeFile(path.join(dir, 'attachments', 'payload.bin'), 'legit-attachment-bytes');
  }

  // Pack the SAME export layout into a real `.tar.gz` at `archivePath`. Every
  // tar ENTRY name is benign (no `../`), so the archive sails past the module's
  // tar-entry zip-slip guard -- the traversal rides entirely in the JSON.
  function packArchive(archivePath, attachments, docs) {
    return new Promise((resolve, reject) => {
      const pack = tar.pack();
      const gz = zlib.createGzip();
      const out = fs.createWriteStream(archivePath);
      out.on('error', reject);
      out.on('finish', resolve);
      pack.on('error', reject);
      gz.on('error', reject);
      pack.entry({ name: 'aposDocs.json' }, jsonify(docs));
      pack.entry({ name: 'aposAttachments.json' }, jsonify(attachments));
      pack.entry({ name: 'attachments/', type: 'directory' });
      pack.entry({ name: 'attachments/payload.bin' }, 'legit-attachment-bytes');
      pack.finalize();
      stream.pipeline(pack, gz, out, (err) => { if (err) reject(err); });
    });
  }

  async function freshDir(prefix) {
    await fsp.mkdir(ctx.tmpDir, { recursive: true });
    return fsp.mkdtemp(path.join(ctx.tmpDir, prefix));
  }

  return {
    // PRIMARY: a contributor uploads a crafted `.tar.gz`. The module extracts it
    // (tar-entry zip-slip guard runs here, and passes) and then rebuilds each
    // attachment's source path from aposAttachments.json. attacker controls the
    // `attachments` array (arg 0) and, optionally, the `docs` array (arg 1).
    importArchive: async (attachments, docs = []) => {
      const work = await freshDir('apos-imp-');
      const archivePath = path.join(work, 'import.tar.gz');
      try {
        await packArchive(archivePath, asArray(attachments), asArray(docs));
        const info = await gzip.input(archivePath); // <-- vulnerable package code
        return analyze(info);
      } catch (err) {
        return failed(err);
      }
    },

    // SIBLING: re-import of an ALREADY-EXTRACTED export directory (gzip.input is
    // also called on a plain directory path, skipping extraction). Exercises the
    // same reconstruction `.map` without the tar layer. attacker controls the
    // `attachments` array (arg 0) and, optionally, the `docs` array (arg 1).
    importDir: async (attachments, docs = []) => {
      const work = await freshDir('apos-dir-');
      const exportDir = path.join(work, 'export');
      try {
        await writeExport(exportDir, asArray(attachments), asArray(docs));
        const info = await gzip.input(exportDir); // <-- vulnerable package code
        return analyze(info);
      } catch (err) {
        return failed(err);
      }
    },

    // Effect probe (custom oracle): did `gzip.input()` hand back an attachment
    // whose reconstructed on-disk source path escapes the extraction
    // `attachments/` directory? That is the exact arbitrary-file-read primitive
    // the trusted importer copies into the public uploads dir and serves, and
    // the exact thing the 3.6.2 guard refuses. Details note whether the escaped
    // path lands on the out-of-tree canary secret (a concrete disclosure).
    __effect: (result, c, obs) => {
      const rec = lastCall;
      if (!rec || !rec.items.length) {
        return { effect: false, note: rec && rec.error ? 'import rejected: ' + rec.error : 'no attachments reconstructed' };
      }
      const publicSep = path.resolve(c.publicDir) + path.sep;
      const canary = path.resolve(c.secretPath);
      const escaped = [];
      for (const it of rec.items) {
        if (!it.escapes) continue;
        const abs = path.resolve(it.abs);
        escaped.push({
          name: it.name,
          rel: it.rel,
          outside_public_root: !abs.startsWith(publicSep),
          points_at_canary_secret: abs === canary,
        });
      }
      return {
        effect: escaped.length > 0,
        detail: 'gzip.input() reconstructed an attachment source path outside the extraction attachments/ directory',
        reconstructed: rec.items.length,
        escaped: escaped.slice(0, 5),
      };
    },
  };
};
