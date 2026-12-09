'use strict';
// Quasar Icon Genie - Path Traversal / Arbitrary File Write (GHSA-wmpw-j6qv-mw88).
//
// Real-world usage modelled: a developer runs `icongenie generate --profile <file>`
// inside a Quasar project. The profile is attacker-shipped JSON (a "ready-made
// Icon Genie profile" from a gist / starter kit / forum) describing assets to
// generate. Each asset's `folder`/`name` is joined onto the project directory
// (`appDir`) with `path.join` and NO containment check
// (lib/utils/get-assets-files.js), so a `..` folder escapes the project and the
// generator writes attacker-influenced icon content to that path.
//
// This harness only sets up a realistic, developer-chosen environment and then
// calls the package's OWN exported entry point `generate(argv)`. Every file
// effect is produced by package code (getAssetsFiles builds the traversed path;
// the generator's `ensureFileSync` + `sharp().toFile()` / `writeFile` performs
// the write). The harness never writes to the traversal target itself.
//
// Layout choice: the throwaway Quasar project lives INSIDE the allowed upload
// root (ctx.uploadDir), so legitimate in-project asset writes are allowed and
// only writes that escape the project are flagged by the path_traversal_write
// oracle. icongenie's hard `process.exit()` (logger.fatal, parse `die`, Joi
// validation failure) is converted into a catchable error so the fixed
// version's "refused, wrote nothing" outcome is observed rather than killing
// the runner mid-flight.

const fs = require('node:fs');
const path = require('node:path');

module.exports = async (lib, ctx) => {
  // A realistic Quasar project directory, placed inside the allowed write root.
  const appDir = path.join(ctx.uploadDir, 'quasar-app');
  fs.mkdirSync(appDir, { recursive: true });
  // app-paths.js discovers the project by walking up from process.cwd() looking
  // for a quasar.config.* file, so provide one and chdir before importing the
  // package (appDir is resolved once, at module import time).
  fs.writeFileSync(path.join(appDir, 'quasar.config.js'), 'export default {}\n');
  process.chdir(appDir);

  // The package is ESM; load its real CLI entry point via the package tree.
  const { generate } = await ctx.importPkg('lib/runner/generate.js');

  const profilePath = path.join(ctx.tmpDir, 'icongenie-profile.json');

  // Invoke icongenie exactly as the CLI does: write the profile JSON to a file
  // and call generate({ profile: <path> }). Developer-chosen params (icon
  // source -> the bundled sample, compression quality) are fixed here; quality
  // 12 selects the no-op png compressor so the run needs only sharp.
  async function runProfile(profileObj) {
    fs.writeFileSync(profilePath, JSON.stringify(profileObj));
    const realExit = process.exit.bind(process);
    process.exit = (code = 0) => { throw new Error('icongenie_process_exit:' + code); };
    try {
      await generate({ profile: profilePath });
      return { generated: true };
    } finally {
      process.exit = realExit;
    }
  }

  return {
    // Attacker controls the profile's `assets` array. Each entry's `folder` and
    // `name` are the traversal vector (joined onto appDir with no containment
    // check). Developer params are fixed.
    //   generate(assets)
    generate: (assets) => runProfile({ params: { quality: 12 }, assets }),

    // Attacker controls the ENTIRE profile object (params + assets) - i.e. the
    // whole ready-made profile file a victim is tricked into running. We only
    // pin the compression quality (a build setting, irrelevant to the flaw) so
    // the sandbox needs no native png compressor.
    //   generate_profile(profile)
    generate_profile: (profile) => {
      const p = (profile && typeof profile === 'object' && !Array.isArray(profile)) ? profile : {};
      return runProfile({ ...p, params: { ...(p.params || {}), quality: 12 } });
    },
  };
};
