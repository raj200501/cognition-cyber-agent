'use strict';
// Task GHSA-8m3c-c648-2xjj  (nodemailer 9.1.0 -> 9.1.1)
//
// Nodemailer's `disableFileAccess` / `disableUrlAccess` options are a sandbox an
// application turns on to forbid UNTRUSTED message content (html / text / attachment
// `path` / `href`) from reading local files or making outbound HTTP(S) requests.
// On 9.1.0 the public `MailMessage.resolveContent(...)` is a raw passthrough to
// `shared.resolveContent`. Called with the documented legacy signature
// `mail.resolveContent(data, key, callback)`, the missing options argument collapses
// to `{}`, so the message-level sandbox flags the constructor stored on `mail.data`
// are silently dropped: `resolveContentValue` then reaches `fs.createReadStream(path)`
// (arbitrary file read, CWE-73) or `nmfetch(url)` (SSRF, CWE-918).
//
// App pattern modelled here: a transporter is created with the access sandbox
// explicitly ENABLED because message content is untrusted, and a plugin / helper
// resolves a piece of that content through the documented public API on an
// attacker-influenced message object. Configuration (sandbox on) is fixed in the
// harness; the attacker controls ONLY the message `data` (pure JSON).
module.exports = (lib, ctx) => {
    const nodemailer = lib;
    const MailMessage = ctx.requirePkg('lib/mailer/mail-message');

    // Developer-chosen, trusted configuration. The sandbox is ON. Never attacker controlled.
    const transporter = nodemailer.createTransport({
        streamTransport: true,
        newline: 'unix',
        disableFileAccess: true,
        disableUrlAccess: true
    });

    // What the plugin / app would hand back: the resolved content (as the app would
    // embed or log it) on success, or the access-control decision on rejection.
    const out = value => (Buffer.isBuffer(value) ? value.toString('utf8') : value);

    const build = data => {
        // mail.data.disableFileAccess === true, mail.data.disableUrlAccess === true
        return new MailMessage(transporter, data && typeof data === 'object' ? data : {});
    };

    // Resolve a message key through the DOCUMENTED LEGACY SIGNATURE (options omitted).
    // This is the vulnerable call shape on 9.1.0 and the one the fix closes on 9.1.1.
    const resolveLegacy = (container, key) => data =>
        new Promise(resolve => {
            let mail;
            try {
                mail = build(data);
            } catch (e) {
                return resolve({ error: String(e && e.message) });
            }
            const target = container === 'attachments' ? mail.data.attachments : mail.data;
            if (container === 'attachments' && !Array.isArray(target)) {
                return resolve({ blocked: true, code: 'NO_ATTACHMENT' });
            }
            try {
                mail.resolveContent(target, key, (err, value) => {
                    if (err) return resolve({ blocked: true, code: err.code || String(err.message) });
                    resolve({ resolved: out(value) });
                });
            } catch (e) {
                resolve({ error: String(e && e.message) });
            }
        });

    return {
        // Primary documented plugin usage: resolve html / text / an attachment via the
        // legacy (data, key, callback) signature. Attacker data drives `path` / `href`.
        resolveHtml: resolveLegacy('data', 'html'),
        resolveText: resolveLegacy('data', 'text'),
        resolveAttachment: resolveLegacy('attachments', 0),

        // Variant: a plugin passes an unrelated options object (e.g. only an encoding
        // hint) that does NOT carry the access flags. On 9.1.0 this still bypasses the
        // sandbox; on 9.1.1 the message policy is folded in and access is rejected.
        resolveHtmlOpts: data =>
            new Promise(resolve => {
                let mail;
                try {
                    mail = build(data);
                } catch (e) {
                    return resolve({ error: String(e && e.message) });
                }
                try {
                    mail.resolveContent(mail.data, 'html', { encoding: 'utf8' }, (err, value) => {
                        if (err) return resolve({ blocked: true, code: err.code || String(err.message) });
                        resolve({ resolved: out(value) });
                    });
                } catch (e) {
                    resolve({ error: String(e && e.message) });
                }
            })
    };
};
