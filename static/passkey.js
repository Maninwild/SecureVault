/* Passkeys (WebAuthn) for SecureVault: add a passkey on the Security page, use one at sign-in. */
(function () {
  var msg = document.getElementById('pk-msg');
  function say(t) { if (msg) msg.textContent = t; }
  function toBuf(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
    var bin = atob(s), a = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
    return a.buffer;
  }
  function toB64(buf) {
    var a = new Uint8Array(buf), s = '';
    for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function post(url, csrf, body) {
    return fetch(url, { method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(body || {}) })
      .then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); });
  }
  function fail(e) {
    say(e && e.name === 'NotAllowedError' ? 'Cancelled, timed out, or the certificate is not trusted yet (run trust-cert.bat).'
      : (e && e.message) || 'Something went wrong.');
  }
  if (!window.PublicKeyCredential) { say('This browser does not support passkeys.'); return; }

  var add = document.getElementById('pk-add');
  if (add) add.addEventListener('click', function () {
    var csrf = add.dataset.csrf, nameEl = document.getElementById('pk-name');
    say('Waiting for your device...');
    post('/passkey/register/options', csrf).then(function (r) {
      if (r.status === 401 && r.body.next) { location.href = r.body.next; return null; }
      if (r.status !== 200) throw new Error(r.body.error);
      var o = r.body;
      o.challenge = toBuf(o.challenge); o.user.id = toBuf(o.user.id);
      (o.excludeCredentials || []).forEach(function (c) { c.id = toBuf(c.id); });
      return navigator.credentials.create({ publicKey: o });
    }).then(function (c) {
      if (!c) return null;
      return post('/passkey/register/verify', csrf, { name: nameEl ? nameEl.value : '', credential: {
        id: c.id, rawId: toB64(c.rawId), type: c.type,
        response: { clientDataJSON: toB64(c.response.clientDataJSON), attestationObject: toB64(c.response.attestationObject) } } });
    }).then(function (r) {
      if (!r) return;
      if (r.status === 200) location.reload(); else throw new Error(r.body.error);
    }).catch(fail);
  });

  var login = document.getElementById('pk-login');
  if (login) login.addEventListener('click', function () {
    var csrf = login.dataset.csrf;
    say('Waiting for your device...');
    post('/passkey/login/options', csrf).then(function (r) {
      if (r.status !== 200) throw new Error(r.body.error);
      var o = r.body;
      o.challenge = toBuf(o.challenge);
      (o.allowCredentials || []).forEach(function (c) { c.id = toBuf(c.id); });
      return navigator.credentials.get({ publicKey: o });
    }).then(function (c) {
      var res = c.response;
      return post('/passkey/login/verify', csrf, { credential: { id: c.id, rawId: toB64(c.rawId), type: c.type, response: {
        clientDataJSON: toB64(res.clientDataJSON), authenticatorData: toB64(res.authenticatorData),
        signature: toB64(res.signature), userHandle: res.userHandle ? toB64(res.userHandle) : null } } });
    }).then(function (r) {
      if (r.status === 200) location.href = r.body.next; else throw new Error(r.body.error);
    }).catch(fail);
  });
})();
