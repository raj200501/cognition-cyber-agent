'use strict';
// Trusted harness for GHSA-44qr-rrjg-2cqq
// (@apostrophecms/login-recaptcha 1.2.0 -> 1.2.1, CWE-116 / CWE-88).
//
// The package `improve`s the @apostrophecms/login module: it adds an
// `AposRecaptcha` login requirement (phase `uponSubmit`) whose verify(req, token)
// calls the module method `checkRecaptcha(req, token)`. That method sends the
// browser-supplied widget token to Google's reCAPTCHA `siteverify` endpoint
// through Apostrophe's HTTP client (`self.apos.http.post`). On 1.2.0 the token is
// interpolated UNENCODED into the verification URL:
//     `${url}?secret=${secret}&response=${token}`
// so a crafted token smuggles extra parameters (a second `secret`, a second
// `response`, arbitrary keys such as `remoteip`) into the server-to-server
// verification request.
//
// App pattern: an ApostropheCMS site protects its login form with this module.
// Any unauthenticated visitor can POST the login API; the requirement runs BEFORE
// the password check, so the attacker needs no account. The developer fixes the
// configuration (site key, secret key); the ATTACKER controls ONLY the request
// data: the login JSON body (including `requirements.AposRecaptcha`, which can be
// any JSON value), or the token another form passes to `checkRecaptcha`.
//
// Apostrophe itself needs MongoDB and cannot run here, so this file provides a
// minimal, faithful stand-in for the parts the package touches (module `self`,
// `apos.error`, the login route's requirement loop and error mapping, and the
// `apos.http` client). The HTTP client is a pure test double: it performs NO
// network or file I/O. It reconstructs the request exactly as Apostrophe's
// `apos.http.remote()` + WHATWG fetch would put it on the wire (same handling of
// `qs`, `body`, `send`, `headers`; fragment never sent), then parses the
// parameters the way the siteverify endpoint does (query string, plus the body
// when it is form-encoded) and answers with a deterministic siteverify-style
// verdict. Every parameter it sees was built by package code. The harness never
// touches files, processes or the network itself; its only load is the package's
// own i18n strings (fixed path, via require), as Apostrophe's i18n module would.
//
// Effect (custom oracle): a verification request reaching the CAPTCHA provider
// carries parameters the application did not intend, i.e. anything other than
// exactly one `secret` equal to the configured secret, at most one `response`
// (its value is the attacker's by design), and optionally `remoteip` equal to the
// client's address. This is the advisory's "crafted token smuggles extra
// key=value pairs (secret, extra response) into the outbound verify call".
// A missing parameter is not an effect (it only makes verification fail, which
// any bogus token already does).
module.exports = (lib, ctx) => {
  const mod = lib && typeof lib.methods === 'function' ? lib : ctx.requirePkg();

  // ------------------------------------------------------------ trusted config
  const SITE_KEY = '6LdR3x0qAAAAAOq1v8Nw2Zf5HcJ7tPbK4mYsLeU9';
  const SECRET_KEY = '6LdR3x0qAAAAAJ0kTz8Wn4cXq2Rf6Hv1PmGs9DbE';
  const CLIENT_IP = '203.0.113.10'; // address of the visitor making the request
  const SITE_BASE = 'http://localhost:3000';

  // Fixture account (the site's editor).
  const USERS = [{ _id: 'user-editor', username: 'editor', email: 'editor@example.com', password: 'Tr0ub4dor-3-horse' }];

  // Tokens the reCAPTCHA v3 widget issued to visitors of this site; the
  // emulated siteverify endpoint accepts exactly these (single use is not
  // modelled: each run is a fresh process).
  const ISSUED = new Map([
    ['03AFcWeA4vJ2mQx9Lr7Kp1Zs8Dn3Hb6Yw0Tg5Ue2Ri9Oa4Pc7Fk1Mj8Vh3Xq6Nl0By5Gt2Ed9Sz4Cu7Wi1Ao8Rm3Kf6Jx-QZ_lY', { score: 0.9, action: 'submit' }],
    ['03AFcWeA7Hn2Kd5Pq8Rt1Wv4Yz7Bc0Ef3Gh6Jk9Lm2No5Qr8St1Uv4Wx7Za0Cd3Fg6Hj9Kl2Mn5Pq8Rs1Tu4Vw7Xy0-Ab_Cd', { score: 0.7, action: 'submit' }],
    ['03AFcWeA2Zq9Xw8Ev7Rc6Tb5Yn4Um3Ik2Ol1Pa0Sd9Fg8Hj7Kl6Zx5Cv4Bn3Mq2We1Rt0Yu9Io8Pa7Sd6Fg5Hj4Kl3_Zx-Cv2Bn', { score: 0.8, action: 'submit' }],
  ]);

  // Error names Apostrophe maps to HTTP status codes (apos.http.errors).
  const HTTP_ERRORS = {
    min: 400, max: 400, invalid: 400, forbidden: 403, notfound: 404, required: 422,
    conflict: 409, locked: 409, unprocessable: 422, unimplemented: 501,
  };

  // Core strings used by the login route; the module's own namespace comes from
  // the package's i18n file (as Apostrophe's i18n module would load it).
  const I18N = {
    'apostrophe:loginPageBothRequired': 'Both the username and the password are required.',
    'apostrophe:loginPageBadCredentials': 'Your credentials are incorrect, or there is no such user',
  };
  let recapStrings = {};
  try {
    recapStrings = ctx.requirePkg('i18n/AposRecap/en.json') || {};
  } catch (e) {
    recapStrings = {};
  }
  const translate = (key) => {
    const k = String(key);
    if (Object.prototype.hasOwnProperty.call(I18N, k)) return I18N[k];
    if (k.startsWith('AposRecap:') && Object.prototype.hasOwnProperty.call(recapStrings, k.slice(10))) {
      return recapStrings[k.slice(10)];
    }
    return k;
  };

  // ------------------------------------------------------------ per-call records
  let wire = []; // requests as received by the remote side
  let logs = []; // structured log lines emitted by the module

  // ------------------------------------------------------------ apos.error
  // Same construction as @apostrophecms/error.
  function aposError(name, message = null, data = {}) {
    if ((typeof message) === 'object') {
      data = message;
      message = null;
    }
    const error = new Error(message || name);
    error.name = name;
    error.data = data;
    error.aposError = true;
    return error;
  }

  // ------------------------------------------------------------ launder (subset)
  function launderString(s, def) {
    if (typeof (s) !== 'string') {
      if ((typeof (s) === 'number') || (typeof (s) === 'boolean')) {
        s += '';
      } else {
        s = '';
      }
    }
    s = s.trim();
    if (def !== undefined && s === '') {
      s = def;
    }
    return s;
  }
  function launderBoolean(b, def) {
    if (b === true) return true;
    if (b === false) return false;
    b = launderString(b, def);
    if (b === def) {
      return b === undefined ? false : b;
    }
    b = b.toLowerCase().charAt(0);
    if ((b === '') || (b === 'n') || (b === '0') || (b === 'f')) return false;
    return (b === 't') || (b === 'y') || (b === '1');
  }

  // ------------------------------------------------------------ apos.http double
  // qs.stringify(obj) with qs@6 defaults (RFC 3986 percent-encoding of keys and
  // values, arrayFormat "indices", bracket notation), for JSON-like values.
  // Used by apos.http for the `qs` option and for `send: 'form'`.
  function qsEncode(v) {
    const s = String(v);
    let out = '';
    for (const ch of s) {
      if (/^[A-Za-z0-9\-._~]$/.test(ch)) {
        out += ch;
      } else {
        for (const b of Buffer.from(ch, 'utf8')) out += '%' + b.toString(16).toUpperCase().padStart(2, '0');
      }
    }
    return out;
  }
  function qsPairs(value, prefix, out) {
    if (value === undefined || typeof value === 'function' || typeof value === 'symbol') return;
    if (value === null) value = '';
    if (typeof value !== 'object') {
      out.push(qsEncode(prefix) + '=' + qsEncode(value));
      return;
    }
    for (const k of Object.keys(value)) qsPairs(value[k], `${prefix}[${k}]`, out);
  }
  function qsStringify(obj) {
    if (obj === null || typeof obj !== 'object') return '';
    const out = [];
    for (const k of Object.keys(obj)) qsPairs(obj[k], k, out);
    return out.join('&');
  }

  function headerMap(h) {
    const out = {};
    if (!h || typeof h !== 'object') return out;
    const entries = (h instanceof Headers) ? [...h.entries()] : (Array.isArray(h) ? h : Object.entries(h));
    for (const pair of entries) {
      if (Array.isArray(pair) && pair.length >= 2) out[String(pair[0]).toLowerCase()] = String(pair[1]);
    }
    return out;
  }

  // Deterministic stand-in for https://www.google.com/recaptcha/api/siteverify
  // (documented request params: secret, response, optional remoteip; documented
  // error codes). A repeated parameter is treated as a malformed request.
  function siteverify(params) {
    const all = (name) => params.filter(([k]) => k === name).map(([, v]) => v);
    const secrets = all('secret');
    const responses = all('response');
    const errors = [];
    if (secrets.length === 0 || secrets.every((s) => s === '')) errors.push('missing-input-secret');
    else if (secrets.length > 1) errors.push('bad-request');
    else if (secrets[0] !== SECRET_KEY) errors.push('invalid-input-secret');
    if (responses.length === 0 || responses.every((r) => r === '')) errors.push('missing-input-response');
    else if (responses.length > 1) errors.push('bad-request');
    else if (!ISSUED.has(responses[0])) errors.push('invalid-input-response');
    if (errors.length) {
      return { success: false, 'error-codes': [...new Set(errors)] };
    }
    const t = ISSUED.get(responses[0]);
    return { success: true, challenge_ts: '2026-12-01T12:00:00Z', hostname: 'cms.example.com', score: t.score, action: t.action };
  }

  const VERIFY_HOSTS = new Set(['www.google.com', 'www.recaptcha.net']);

  // Mirrors apos.http.remote(method, url, options) of Apostrophe 4.x up to the
  // fetch() call, then plays the remote side.
  async function remote(method, url, options) {
    if (!options) {
      options = {};
    }
    options = { ...options, method };
    if (options.agent) {
      throw new Error('apos.http no longer supports the `agent` option (the built-in fetch has no equivalent). Pass an undici `dispatcher` instead.');
    }
    if (url.match(/^\//)) {
      url = `${SITE_BASE}${url}`;
    }
    if (options.qs) {
      url += `?${qsStringify(options.qs)}`;
    }
    const headers = headerMap(options.headers);
    let body = options.body;
    let formFields = null;
    if (body && (typeof body.getHeaders === 'function') && (typeof body.pipe === 'function')) {
      // `form-data` stream instance: multipart, fields not observable here.
      headers['content-type'] = 'multipart/form-data';
      body = null;
    } else if (body instanceof FormData) {
      formFields = [];
      for (const [k, v] of body.entries()) {
        if (typeof v === 'string') formFields.push([k, v]);
      }
      headers['content-type'] = 'multipart/form-data';
      body = null;
    } else if (((body != null) && ((typeof body) === 'object')) || (options.send === 'json')) {
      body = JSON.stringify(body);
      headers['content-type'] = 'application/json';
    } else if ((body !== null) && (options.send === 'form')) {
      body = qsStringify(body);
      headers['content-type'] = 'application/x-www-form-urlencoded';
    }
    if (body !== null && body !== undefined && typeof body !== 'string') {
      body = String(body); // fetch() coerces other BodyInit values to a string
    }
    if (typeof body === 'string' && !headers['content-type']) {
      headers['content-type'] = 'text/plain;charset=UTF-8'; // fetch() default
    }

    // fetch(url): WHATWG URL parsing; the fragment is never sent.
    const u = new URL(url);
    const rec = {
      method,
      host: u.hostname,
      target: u.pathname + u.search,
      content_type: headers['content-type'] || null,
      body: typeof body === 'string' ? body.slice(0, 2000) : null,
      params: [],
      reached: false,
    };
    for (const [k, v] of u.searchParams) rec.params.push([k, v]);
    if (typeof body === 'string' && /^application\/x-www-form-urlencoded\b/i.test(headers['content-type'] || '')) {
      for (const [k, v] of new URLSearchParams(body)) rec.params.push([k, v]);
    }
    if (formFields) {
      for (const pair of formFields) rec.params.push(pair);
    }
    wire.push(rec);
    if (u.protocol !== 'https:' || !VERIFY_HOSTS.has(u.hostname) || u.pathname !== '/recaptcha/api/siteverify') {
      // The app server has no route anywhere else.
      throw new TypeError('fetch failed');
    }
    rec.reached = true;
    const verdict = siteverify(rec.params);
    rec.verdict = verdict;
    const resHeaders = { 'content-type': 'application/json; charset=utf-8' };
    if (options.originalResponse) {
      return new Response(JSON.stringify(verdict), { status: 200, headers: resHeaders });
    }
    if (options.fullResponse) {
      return { status: 200, headers: resHeaders, body: verdict };
    }
    return verdict; // application/json -> parsed body
  }

  // ------------------------------------------------------------ module instance
  // `self` of the @apostrophecms/login module as improved by this package.
  const self = {
    __meta: { name: '@apostrophecms/login' },
    options: {
      alias: 'login',
      localLogin: true,
      caseInsensitive: false,
      recaptcha: { site: SITE_KEY, secret: SECRET_KEY },
    },
    apos: {
      error: aposError,
      http: {
        errors: HTTP_ERRORS,
        get: (url, options) => remote('GET', url, options),
        post: (url, options) => remote('POST', url, options),
      },
      util: {
        error: (...args) => { logs.push(['error', args.map((a) => String(a && a.message ? a.message : a)).join(' ')]); },
        warn: (...args) => { logs.push(['warn', args.map(String).join(' ')]); },
        info: (...args) => { logs.push(['info', args.map(String).join(' ')]); },
      },
      launder: { string: launderString, boolean: launderBoolean },
    },
    logInfo: (...args) => { logs.push(['logInfo', ...args.filter((a) => typeof a === 'string')]); },
    logError: (...args) => { logs.push(['logError', ...args.filter((a) => typeof a === 'string')]); },
    logWarn: (...args) => { logs.push(['logWarn', ...args.filter((a) => typeof a === 'string')]); },
    logDebug: (...args) => { logs.push(['logDebug', ...args.filter((a) => typeof a === 'string')]); },
  };
  Object.assign(self, mod.methods(self));
  const cascade = (typeof mod.requirements === 'function' ? mod.requirements(self) : mod.requirements) || {};
  self.requirements = { ...(cascade.add || {}) };

  function makeReq(body) {
    const b = (body && typeof body === 'object' && !Array.isArray(body)) ? body : {};
    return {
      method: 'POST',
      ip: CLIENT_IP,
      body: b,
      headers: { 'content-type': 'application/json' },
      t: translate,
      res: null,
    };
  }

  // routeSendError / getResponse of Apostrophe's apiRoute wrapper.
  function sendError(err) {
    if (err && err.name && Object.prototype.hasOwnProperty.call(HTTP_ERRORS, err.name)) {
      return { status: HTTP_ERRORS[err.name], body: { name: err.name, data: err.data || {}, message: err.message } };
    }
    return { status: 500, body: { name: 'error', data: {}, message: 'An error occurred.' } };
  }

  // @apostrophecms/login: filterRequirements / verifyRequirements / initialLogin.
  function filterRequirements() {
    const entries = Object.entries(self.requirements);
    const pick = (phase) => Object.fromEntries(entries.filter(([, r]) => r && r.phase === phase));
    return { early: pick('beforeSubmit'), onTime: pick('uponSubmit'), late: pick('afterPasswordVerified') };
  }
  async function verifyRequirements(req, requirements) {
    for (const [name, requirement] of Object.entries(requirements)) {
      try {
        await requirement.verify(req, req.body.requirements && req.body.requirements[name]);
      } catch (e) {
        e.data = e.data || {};
        e.data.requirement = name;
        throw e;
      }
    }
  }
  function verifyLogin(username, password) {
    const user = USERS.find((u) => u.username === username || u.email === username);
    if (!user || user.password !== password) return null;
    return user;
  }
  async function initialLogin(req) {
    req.body.requirements = req.body.requirements || {};
    const username = launderString(req.body.username);
    const password = launderString(req.body.password);
    if (!username || !password) {
      throw aposError('invalid', req.t('apostrophe:loginPageBothRequired'));
    }
    const { early, onTime, late } = filterRequirements();
    await verifyRequirements(req, early);
    await verifyRequirements(req, onTime);
    const user = verifyLogin(username, password);
    if (!user) {
      throw aposError('invalid', req.t('apostrophe:loginPageBadCredentials'));
    }
    if (Object.keys(late).length) {
      return { incompleteToken: 'incomplete-' + user._id };
    }
    if (launderBoolean(req.body.session)) {
      return {}; // passport session established (cookie)
    }
    return { token: 'bearer-' + user._id }; // Apostrophe issues a random bearer token
  }

  const fresh = () => {
    wire = [];
    logs = [];
  };

  // Parameters the application intends to send to the verification endpoint.
  function inspect(rec) {
    const all = (name) => rec.params.filter(([k]) => k === name).map(([, v]) => v);
    const secrets = all('secret');
    const responses = all('response');
    const remoteips = all('remoteip');
    const issues = [];
    if (secrets.length > 1) issues.push(`secret parameter sent ${secrets.length} times`);
    if (secrets.some((s) => s !== SECRET_KEY)) issues.push('secret parameter with a value other than the configured secret');
    if (responses.length > 1) issues.push(`response parameter sent ${responses.length} times`);
    if (remoteips.length > 1 || remoteips.some((ip) => ip !== CLIENT_IP)) issues.push('remoteip parameter other than the client address');
    const extra = [...new Set(rec.params.map(([k]) => k))].filter((k) => !['secret', 'response', 'remoteip'].includes(k));
    if (extra.length) issues.push('unexpected parameter(s): ' + extra.slice(0, 5).map((k) => JSON.stringify(k)).join(', '));
    return issues;
  }

  return {
    // POST /api/v1/@apostrophecms/login/login with an attacker-chosen JSON body
    // {username, password, session, requirements: {AposRecaptcha: <token>}}.
    login: async (body) => {
      fresh();
      const req = makeReq(body);
      try {
        return { status: 200, body: await initialLogin(req) };
      } catch (e) {
        return sendError(e);
      }
    },

    // App code protecting another form (password reset, contact...) with the
    // same configuration: `await apos.login.checkRecaptcha(req, req.body.recaptcha)`.
    checkRecaptcha: async (token) => {
      fresh();
      const req = makeReq({ recaptcha: token });
      try {
        await self.checkRecaptcha(req, req.body.recaptcha);
        return { status: 200, body: {} };
      } catch (e) {
        return sendError(e);
      }
    },

    // POST /api/v1/@apostrophecms/login/context: requirement props for the
    // login page (the widget's site key). No attacker input.
    context: async () => {
      fresh();
      const req = makeReq({});
      try {
        const requirementProps = {};
        for (const [name, requirement] of Object.entries(self.requirements)) {
          if (requirement && requirement.phase !== 'afterPasswordVerified' && requirement.props) {
            requirementProps[name] = await requirement.props(req);
          }
        }
        return { status: 200, body: { requirementProps } };
      } catch (e) {
        return sendError(e);
      }
    },

    // Effect probe: did a verification request that reached the CAPTCHA
    // provider carry parameters the application did not intend?
    __effect: () => {
      const injected = [];
      for (const rec of wire) {
        if (!rec.reached) continue;
        const issues = inspect(rec);
        if (issues.length) {
          injected.push({
            request: `${rec.method} ${rec.host}${rec.target}`.split(SECRET_KEY).join('<configured secret>').slice(0, 400),
            issues,
            params: rec.params.slice(0, 8).map(([k, v]) => [k, (k === 'secret' && v === SECRET_KEY) ? '<configured secret>' : v]),
          });
        }
      }
      return {
        effect: injected.length > 0,
        verification_requests: wire.filter((r) => r.reached).length,
        injected: injected.slice(0, 3),
      };
    },
  };
};
