// ═══════════════════════════════════════════════════════════════════
// INGLESIDE RFS OPS HUB — sign-in helper used by every page.
// No PINs or secrets live here: the Auth service (Apps Script) checks
// everything and hands back a signed pass, kept in this browser.
// ═══════════════════════════════════════════════════════════════════
(function (global) {
  var AUTH_URL = 'https://script.google.com/macros/s/AKfycbzVuXzx1ZUg8iVOR7PQ3JKgyGx2t2FFrb64eruWvfGOTTmNgyQsDASMVmqi7wnMzs1GQg/exec';
  var KEY_MEMBER = 'opshub_member';
  var KEY_ADMIN = 'opshub_admin';
  var KEY_EQUIP = 'opshub_equipment';
  var KEY_ROLE = 'opshub_last_role';
  var KEY_SHARED = 'opshub_shared_device';

  var MESSAGES = {
    wrong_pin: 'Incorrect PIN. Try again.',
    locked: 'Too many wrong PINs. The PIN screen is locked for 15 minutes.',
    not_configured: "The Ops Hub isn't set up yet. Contact the brigade admin.",
    signin: 'Your hub sign-in has expired. Enter the brigade PIN again.',
    no_role: "Couldn't send a code for that role. Ask an officer to check the admin list.",
    too_many: 'Too many codes requested for this role. Wait 15 minutes and try again.',
    expired: 'That code has expired. Request a new one.',
    wrong_code: 'Incorrect code. Check the email and try again.',
    network: "Couldn't reach the Ops Hub. Check your connection and try again.",
    server_error: 'Something went wrong. Try again in a minute.',
    bad_request: 'Something went wrong. Try again in a minute.'
  };

  try { localStorage.removeItem('hub_global_authed'); } catch (e) {}  // old client-side PIN flag

  function call(action, data) {
    var body = Object.assign({ action: action }, data || {});
    return fetch(AUTH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify(body)
    }).then(function (r) { return r.json(); })
      .catch(function () { return { ok: false, error: 'network' }; });
  }

  // Reads the expiry inside a pass without trusting it (the server still checks the signature).
  function expiryOf(token) {
    try {
      var p = token.split('.')[0].replace(/-/g, '+').replace(/_/g, '/');
      while (p.length % 4) p += '=';
      return JSON.parse(atob(p)).exp || 0;
    } catch (e) { return 0; }
  }

  function get(key) {
    var t = '';
    try { t = localStorage.getItem(key) || ''; } catch (e) {}
    if (t && expiryOf(t) * 1000 > Date.now()) return t;
    if (t) { try { localStorage.removeItem(key); } catch (e) {} }
    return '';
  }

  function set(key, token) { try { localStorage.setItem(key, token); } catch (e) {} }
  function clear(key) { try { localStorage.removeItem(key); } catch (e) {} }

  var OpsHubAuth = {
    message: function (code) { return MESSAGES[code] || MESSAGES.server_error; },

    // A hub pass, or an officer pass (which also counts as a hub pass).
    memberToken: function () { return get(KEY_MEMBER) || get(KEY_ADMIN) || get(KEY_EQUIP); },
    adminToken: function () { return get(KEY_ADMIN); },
    // Truck Checks settings: an Equipment pass, or an admin pass.
    equipmentToken: function () { return get(KEY_EQUIP) || get(KEY_ADMIN); },
    lastRole: function () { try { return localStorage.getItem(KEY_ROLE) || ''; } catch (e) { return ''; } },
    sharedDevice: function () { try { return localStorage.getItem(KEY_SHARED) === '1'; } catch (e) { return false; } },

    hubLogin: function (pin) {
      return call('hubLogin', { pin: pin }).then(function (r) {
        if (r.ok) set(KEY_MEMBER, r.token);
        return r;
      });
    },

    // Asks the server whether a stored pass is still good (PIN changed, role removed...).
    check: function (need) {
      var t = need === 'admin' ? get(KEY_ADMIN) : need === 'equipment' ? OpsHubAuth.equipmentToken() : OpsHubAuth.memberToken();
      if (!t) return Promise.resolve({ ok: false });
      return call('verify', { token: t, need: need }).then(function (r) {
        if (!r.ok && r.error !== 'network') {
          if (need === 'admin') clear(KEY_ADMIN);
          else if (need === 'equipment') clear(KEY_EQUIP);
          else { clear(KEY_MEMBER); clear(KEY_ADMIN); clear(KEY_EQUIP); }
        }
        if (r.error === 'network') return { ok: true, offline: true };  // don't sign people out offline
        return r;
      });
    },

    // scope = 'admin' (default, Personnel / Admin) or 'equipment' (Truck Checks settings).
    roles: function (scope) {
      return call('roles', { token: OpsHubAuth.memberToken(), scope: scope || 'admin' });
    },

    requestCode: function (role, scope) {
      try { localStorage.setItem(KEY_ROLE, role); } catch (e) {}
      return call('requestCode', { token: OpsHubAuth.memberToken(), role: role, scope: scope || 'admin' });
    },

    verifyCode: function (role, code, shared, scope) {
      try { localStorage.setItem(KEY_SHARED, shared ? '1' : '0'); } catch (e) {}
      return call('verifyCode', { token: OpsHubAuth.memberToken(), role: role, code: code, shared: !!shared, scope: scope || 'admin' })
        .then(function (r) {
          if (r.ok) set(scope === 'equipment' ? KEY_EQUIP : KEY_ADMIN, r.token);
          return r;
        });
    },

    signOutAdmin: function () { clear(KEY_ADMIN); },
    signOutEquipment: function () { clear(KEY_EQUIP); },
    signOutAll: function () { clear(KEY_ADMIN); clear(KEY_EQUIP); clear(KEY_MEMBER); },

    // For app pages: loads the Apps Script app with the pass, or sends the
    // person to sign in first. need = 'member', 'admin', or 'none' (anyone
    // can view; a pass is passed along if there is one, for officer settings).
    // An admin pass is preferred where it's accepted, so officer-only
    // settings inside member apps work.
    // opts.hub: also tell the app which hub page opened it (for its "Sign in" links).
    openApp: function (iframeId, appUrl, need, opts) {
      var token = need === 'admin' ? get(KEY_ADMIN) : (get(KEY_ADMIN) || get(KEY_EQUIP) || get(KEY_MEMBER));
      if (!token && need !== 'none') {
        window.location.replace(need === 'admin' ? 'personnel.html' : 'index.html');
        return;
      }
      var frame = document.getElementById(iframeId);
      var q = [];
      if (token) q.push('t=' + encodeURIComponent(token));
      if (opts && opts.hub) q.push('hub=' + encodeURIComponent(location.origin));
      frame.src = q.length ? appUrl + (appUrl.indexOf('?') < 0 ? '?' : '&') + q.join('&') : appUrl;
    }
  };

  global.OpsHubAuth = OpsHubAuth;
})(window);
