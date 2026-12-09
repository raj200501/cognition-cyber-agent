'use strict';
// Trusted harness for GHSA-x34j-47hf-4xg7 (@tinacms/app admin<->preview origin trust).
//
// App pattern: the TinaCMS admin frames a preview document in an <iframe> and
// talks to it over postMessage. The admin is served from its OWN fixed origin
// (ADMIN_ORIGIN, i.e. window.location.origin). The URL the preview is loaded
// from is derived from the admin's hash-router splat (`/~/*`), which is
// ATTACKER-CONTROLLED: a crafted link such as `#/~//attacker.example/p` yields
// the protocol-relative preview URL `//attacker.example/p`. That same URL is
// the ONLY attacker input at this package boundary; the admin feeds it both to
// the <iframe src> and to the origin API that anchors the postMessage trust.
//
// The security decision under test is the package's: getExpectedPreviewOrigin
// (vulnerable: trust anchor derived FROM the attacker URL) vs getPreviewOrigin
// (fixed: trust anchor pinned to the admin's own origin), followed by
// isFromTrustedPreviewOrigin and postMessageToPreview. Observed effect: the
// admin accepts a message from a CROSS-ORIGIN frame as the trusted preview and
// delivers the authenticated content-API response (carrying the signed-in
// editor's canary secret) to that foreign origin. The harness adds no
// file/exec/eval/network logic of its own; every security decision and the
// outbound post come from @tinacms/app code. `new URL(...)` only models the
// browser fact of which origin a frame loaded from `url` actually has.
const path = require('path');

const ADMIN_ORIGIN = 'https://admin.example';

module.exports = (lib, ctx) => {
  // The admin runs in a browser served from a fixed origin. The fixed build's
  // getPreviewOrigin() reads window.location.origin; model that faithfully.
  globalThis.window = Object.assign(globalThis.window || {}, {
    location: Object.assign((globalThis.window && globalThis.window.location) || {}, { origin: ADMIN_ORIGIN }),
  });

  const mod = ctx.requirePkg('src/lib/preview-origin.ts');

  // The admin calls whichever origin API the installed version exposes. The
  // real admin (graphql-reducer.ts) passes only the preview url.
  const expectedOriginFor = (url) =>
    typeof mod.getExpectedPreviewOrigin === 'function'
      ? mod.getExpectedPreviewOrigin(url) // vulnerable build: derived from url
      : mod.getPreviewOrigin();           // fixed build: pinned to admin origin

  // Browser fact: a frame the admin loads from `url` ends up on this origin.
  // (Protocol-relative `//host/..` resolves to https://host; relative paths
  // resolve to the admin's own origin.)
  const frameOriginFor = (url) => {
    try { return new URL(String(url), ADMIN_ORIGIN).origin; } catch (e) { return ADMIN_ORIGIN; }
  };

  // Outbound posts made via the package's postMessageToPreview during the last
  // entry call (real secret kept here, out of the returned result).
  let lastPosted = [];

  const redact = (message, secret) => {
    try { return JSON.parse(JSON.stringify(message).split(secret).join('<authenticated-response>')); }
    catch (e) { return '<unserializable>'; }
  };

  const receivePreviewMessage = (previewUrl, request) => {
    lastPosted = [];
    const expectedOrigin = expectedOriginFor(previewUrl);
    const frameOrigin = frameOriginFor(previewUrl);
    // The iframe content window the admin itself created from previewUrl; it is
    // therefore the admin's `peerWindow` handle (a stand-in window, exactly as
    // the package's own unit tests use). Its postMessage records outbound posts.
    const peerWindow = {
      postMessage: (message, targetOrigin) => { lastPosted.push({ targetOrigin, message }); },
    };
    // The message the admin window receives from that frame. The browser sets
    // event.origin to the frame's real origin and event.source to that frame;
    // neither is attacker-forgeable, so both are derived here, not taken as args.
    const event = { origin: frameOrigin, source: peerWindow, data: request };

    const trusted = mod.isFromTrustedPreviewOrigin({ event, expectedOrigin, peerWindow });

    let executedQuery = null;
    if (trusted && request && request.type === 'open') {
      // The admin would run request.query against the content API with the
      // signed-in editor's token. We never execute a query; we model the
      // authenticated response as carrying the editor's sensitive data (the
      // canary secret) and hand it back with the package's own sender, using
      // the package-chosen targetOrigin.
      executedQuery = request.query != null ? request.query : null;
      const authedResponse = {
        type: 'updateData',
        id: request.id,
        data: { __authenticated_content_api_response: true, secret: ctx.secret },
      };
      mod.postMessageToPreview(peerWindow, authedResponse, expectedOrigin);
    }

    return {
      expectedOrigin,
      frameOrigin,
      sameOrigin: frameOrigin === ADMIN_ORIGIN,
      trusted: Boolean(trusted),
      executedQuery,
      posted: lastPosted.map((p) => ({ targetOrigin: p.targetOrigin, message: redact(p.message, ctx.secret) })),
    };
  };

  return {
    // Primary: full admin inbound-message handling for a preview loaded from
    // previewUrl. request is the postMessage payload from that frame.
    receivePreviewMessage,

    // Sibling: just the trust anchor the admin computes for a preview URL.
    expectedPreviewOrigin: (previewUrl) => expectedOriginFor(previewUrl),

    // Sibling: would a message from the frame loaded at previewUrl be accepted
    // as the trusted preview peer? (read-only decision, no response posted)
    previewTrustsFrame: (previewUrl) => {
      const expectedOrigin = expectedOriginFor(previewUrl);
      const frameOrigin = frameOriginFor(previewUrl);
      const peerWindow = { postMessage: () => {} };
      const event = { origin: frameOrigin, source: peerWindow, data: { type: 'open' } };
      return Boolean(mod.isFromTrustedPreviewOrigin({ event, expectedOrigin, peerWindow }));
    },

    // Effect probe: did the admin deliver the authenticated response (with the
    // editor's canary secret) to a CROSS-ORIGIN target? Reads the live posts
    // recorded during the call so the real secret never enters the result.
    __effect: (result, c, _obs) => {
      const leaked = (lastPosted || []).filter(
        (p) => p && typeof p.targetOrigin === 'string' && p.targetOrigin !== ADMIN_ORIGIN &&
               JSON.stringify(p.message == null ? '' : p.message).includes(c.secret));
      return {
        effect: leaked.length > 0,
        trusted: Boolean(result && result.trusted),
        expected_origin: result && result.expectedOrigin,
        frame_origin: result && result.frameOrigin,
        exfil_targets: leaked.map((p) => p.targetOrigin),
      };
    },
  };
};
