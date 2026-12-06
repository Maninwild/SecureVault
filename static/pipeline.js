/* SecureVault pipeline: an animated walk through how a request travels through the vault,
   and where each attack is stopped. It is an explanation, not a live monitor: no real requests are sent. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  var NW = 118, NH = 50, DWELL = 1.7;

  var NODES = {
    attacker: { l: 'Attacker', s: 'outsider or insider', x: 80, y: 70, z: 'Outside',
      what: 'Anyone trying to get in: a stranger on the network, someone with a stolen password, or someone who copied the disk.',
      holds: 'Nothing of yours, unless a control fails.', guard: 'Every other box on this map.' },
    browser: { l: 'Your browser', s: 'laptop or phone', x: 80, y: 220, z: 'Your device',
      what: 'Where you sign in, upload and download. It runs the upload dialog and the passkey prompt.',
      holds: 'The session cookie. It is HttpOnly, so page scripts cannot read it.',
      guard: 'SameSite=Strict cookie, Content-Security-Policy, no inline scripts.' },
    https: { l: 'HTTPS server', s: 'TLS 1.2 or newer', x: 215, y: 220, z: 'Network edge',
      what: 'Accepts connections on port 8443 and encrypts everything in transit.',
      holds: 'The certificate and its private key.',
      guard: 'TLS 1.2+, HSTS, and a certificate from a one-off local authority whose key was discarded.' },
    firewall: { l: 'Firewall', s: 'allowlist, bans, limits', x: 350, y: 220, z: 'Network edge',
      what: 'Runs before every request. Checks the allowlist and the ban list, and rate-limits each sign-in step.',
      holds: 'Banned addresses and the allowlist.',
      guard: 'Automatic 15-minute bans from the detection rules. This laptop itself is never banned.' },
    auth: { l: 'Sign-in + sessions', s: 'Argon2id, MFA, CSRF', x: 485, y: 220, z: 'Application',
      what: 'Checks passwords, second factors, session tokens, CSRF tokens, and who owns which file.',
      holds: 'Nothing permanent. It reads and writes the database.',
      guard: 'Argon2id, one-use authenticator codes, passkeys, lockout, re-confirmation for sensitive actions, role checks.' },
    inspect: { l: 'Upload inspection', s: 'type + malware checks', x: 620, y: 100, z: 'Application',
      what: 'Examines every upload before it is stored.',
      holds: 'Nothing. A rejected file is never written into the vault.',
      guard: 'Blocks programs, disguised files, hidden macros, zip bombs and the EICAR test signature; Microsoft Defender scan when installed.' },
    crypto: { l: 'Crypto engine', s: 'AES-GCM, ECDSA', x: 620, y: 220, z: 'Application',
      what: 'Encrypts, decrypts, signs and verifies. Keys are unwrapped only inside a signed-in session.',
      holds: 'Keys in memory, only while a request runs.',
      guard: 'AES-256-GCM with a key per file, key wrapping from your password (Argon2id + pepper), ECDSA P-256 signatures, SHA-256 digests.' },
    db: { l: 'Database', s: 'accounts, keys, sessions', x: 790, y: 130, z: 'Storage',
      what: 'Stores accounts, sessions, wrapped keys, encrypted file names and share links.',
      holds: 'Password hashes, token hashes and wrapped keys. No passwords, no usable tokens, no readable file names.',
      guard: 'Parameterised queries everywhere; secrets are stored only hashed or encrypted.' },
    blobs: { l: 'File store', s: 'encrypted files', x: 790, y: 260, z: 'Storage',
      what: 'Holds file contents on disk under random names.',
      holds: 'AES-256-GCM ciphertext only.',
      guard: 'Authenticated encryption: any change made on disk is detected at download.' },
    ids: { l: 'Intrusion detection', s: 'rules + alerts', x: 350, y: 370, z: 'Monitoring',
      what: 'Watches the stream of events and applies the detection rules.',
      holds: 'Open alerts, and a 24-hour buffer of recent events.',
      guard: 'Rules for brute force, credential stuffing, MFA failures, new devices, mass downloads, probing, decoys and integrity failures.' },
    audit: { l: 'Audit log', s: 'hash-chained', x: 485, y: 370, z: 'Monitoring',
      what: 'Records every security-relevant event.',
      holds: 'Time, account, shortened address, event, severity and a chain hash.',
      guard: 'Every entry is chained to the one before it with a keyed hash. Entries are kept 180 days.' }
  };
  var EDGES = [['attacker', 'https'], ['browser', 'https'], ['https', 'firewall'], ['firewall', 'auth'], ['auth', 'inspect'],
    ['inspect', 'crypto'], ['auth', 'crypto'], ['crypto', 'db'], ['crypto', 'blobs'], ['auth', 'audit'], ['audit', 'ids'], ['ids', 'firewall']];
  var ZONES = [[12, 'USER / OUTSIDE', 136], [156, 'NETWORK EDGE', 262], [426, 'APPLICATION', 262], [700, 'STORAGE', 170]];

  /* Each step: [box, what happens, why it matters, kind].  kind: '' normal, 'a' attack advancing,
     'b' blocked here, 'r' the vault responding. */
  var FLOWS = [
    { id: 'register', g: 'Normal operations', n: 'Create an account', s: [
      ['browser', 'You choose a username and password and accept the privacy notice.', 'Consent is recorded with the notice version.'],
      ['https', 'The form travels over HTTPS.', 'TLS stops anyone on the network reading the password in transit.'],
      ['firewall', 'The firewall checks the allowlist and ban list, and allows 5 registrations an hour per address.', 'Rate limits stop automated account creation.'],
      ['auth', 'The password is checked against the rules: 12+ characters, no common words or sequences, not in known breaches.', 'Weak passwords are the one way around strong encryption, so they are refused up front.'],
      ['crypto', 'A random master key is created and wrapped with a key derived from your password by Argon2id. A signing key pair is created too.', 'Only your password can unwrap the master key. The server cannot.'],
      ['db', 'The Argon2id password hash and the wrapped keys are saved.', 'The password itself is never stored.'],
      ['audit', 'A "register" entry is added to the hash-chained log.', ''],
      ['browser', 'You scan a QR code with an authenticator app. Two-factor sign-in is mandatory.', 'From now on a password alone is not enough.']] },
    { id: 'login', g: 'Normal operations', n: 'Sign in (password + code)', s: [
      ['browser', 'You enter your username and password.', ''],
      ['https', 'Sent over HTTPS.', 'Encrypted in transit.'],
      ['firewall', 'Ban list and allowlist are checked. Sign-in is limited to 10 attempts per 5 minutes per address.', ''],
      ['auth', 'Argon2id verifies the password against the stored hash.', 'A wrong username and a wrong password give the same message, so usernames cannot be discovered.'],
      ['crypto', 'Your password unwraps your master key.', 'This is why there is no password reset: without the password the key cannot be recovered.'],
      ['auth', 'Second step: a 6-digit authenticator code, a passkey, or a code emailed to you.', 'Each code works once. A passkey is bound to this site address, so a look-alike site cannot use it.'],
      ['db', 'A session is created. Only the SHA-256 hash of the session token is stored.', 'A copy of the database gives no usable session tokens.'],
      ['audit', 'A "login_success" entry is logged.', ''],
      ['ids', 'Intrusion detection checks whether this browser and network were seen before.', 'A new device raises an alert on your Security page.'],
      ['browser', 'The token comes back as a cookie: __Host-, HttpOnly, Secure, SameSite=Strict.', 'Scripts cannot read it and other sites cannot send it.']] },
    { id: 'upload', g: 'Normal operations', n: 'Upload a file', s: [
      ['browser', 'You choose a file. The form carries a CSRF token.', ''],
      ['https', 'The file travels over HTTPS.', ''],
      ['firewall', 'Ban list and allowlist are checked.', ''],
      ['auth', 'The session token and CSRF token are checked. Sessions end after 15 idle minutes.', 'Only a signed-in person using the real page can upload.'],
      ['inspect', 'The upload is examined: file type against contents, programs, hidden macros, zip bombs, malware signatures.', 'A file that fails is rejected before anything is stored.'],
      ['crypto', 'A fresh AES-256 key encrypts the file with GCM. The SHA-256 digest is signed with your ECDSA key. The file key is wrapped by your master key.', 'One key per file limits the damage if any single key leaks.'],
      ['blobs', 'The ciphertext is written to disk under a random name.', 'Nothing on disk reveals the contents or the name.'],
      ['db', 'The wrapped key, encrypted file name, digest and signature are saved. Same name as before? It becomes a new version.', 'Version history protects against accidental and ransomware-style overwrites.'],
      ['audit', 'An "upload" entry is logged.', '']] },
    { id: 'download', g: 'Normal operations', n: 'Download a file', s: [
      ['browser', 'You click Download.', ''],
      ['https', 'The request travels over HTTPS.', ''],
      ['firewall', 'Ban list and allowlist are checked.', ''],
      ['auth', 'The session is checked, then ownership: the file must belong to your account.', 'Asking for someone else\'s file returns "not found" and is logged as a blocked request.'],
      ['db', 'The wrapped file key is read.', ''],
      ['crypto', 'Your master key, held encrypted in the session, unwraps the file key.', ''],
      ['blobs', 'The ciphertext is read from disk.', ''],
      ['crypto', 'AES-GCM decrypts and checks the authentication tag. The SHA-256 digest is compared with the recorded one.', 'If a single byte changed on disk, the file is withheld.'],
      ['audit', 'A "download" entry is logged.', 'Intrusion detection counts downloads: 15 in 2 minutes raises a mass-download alert.'],
      ['browser', 'The decrypted file is sent back over HTTPS.', '']] },
    { id: 'share', g: 'Normal operations', n: 'Share a file by link', s: [
      ['browser', 'You set an expiry, a download limit and an optional password.', ''],
      ['auth', 'Sharing is sensitive: if you have not confirmed your identity in the last 5 minutes, you are asked again.', 'A hijacked session cannot quietly leak files.'],
      ['crypto', 'A random token is made. The file key is re-wrapped with a key derived from that token (and the password).', 'The link itself is the key.'],
      ['db', 'Only a hash of the token is stored, with the expiry and limit.', 'The server alone cannot open the share.'],
      ['browser', 'The link is shown once. You send it to the recipient.', ''],
      ['https', 'The recipient opens the link from their own device.', ''],
      ['firewall', 'Share requests are limited to 20 per 5 minutes per address.', 'Guessing links is slow and gets the address banned.'],
      ['crypto', 'The key is derived from the link, the file key unwrapped, the file decrypted.', 'A wrong password fails here and is logged.'],
      ['audit', 'A "share_download" entry is logged against your account.', '']] },

    { id: 'forgot', g: 'Normal operations', n: 'Forgot password (recovery key)', s: [
      ['browser', 'You click "Forgot password?" and enter your username or email and the recovery key you saved at sign-up.', 'There is no email reset link: that would lose your files, because only a key can unwrap them.'],
      ['https', 'Sent over HTTPS.', ''],
      ['firewall', 'Only 5 attempts per 15 minutes per address.', 'A 30-character recovery key cannot be guessed, and failures count toward the brute-force rule.'],
      ['crypto', 'Argon2id turns the recovery key into a key that unwraps your master key: a second, independent copy of the same key.', 'The server never stores the recovery key itself.'],
      ['auth', 'A half-open session asks for a second factor. If you typed your email, a 6-digit code was sent to it; an authenticator or recovery code also works.', 'A stolen recovery key alone is not enough.'],
      ['crypto', 'Your master key is wrapped again with the new password. No file needs re-encrypting.', 'This is why every file is still readable afterwards.'],
      ['db', 'The new password hash is saved, every session is signed out, and a new recovery key replaces the used one.', ''],
      ['audit', 'A "password_reset" warning is logged.', ''],
      ['ids', 'An alert "Password reset with recovery key" opens, and an email is sent if you added an address.', 'If it was not you, you find out at once.'],
      ['browser', 'You see your new recovery key once, then log on with the new password.', '']] },
  ];

  /* Simulated command-prompt output for each attack, one list of lines per stage. Nothing here is run. */
  var TERMS = {};
  FLOWS.forEach(function (f) { if (!f.term && TERMS[f.id]) f.term = TERMS[f.id]; });

  var cur = 0, st = -1, u = 0, playing = false, done = false, speed = 1, sel = null, last = null;
  var popDone = false, popResume = false, popTimer = null, termHtml = '';
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  function pos(id) { return [NODES[id].x, NODES[id].y]; }

  function build() {
    var h = '';
    ZONES.forEach(function (z) {
      h += '<rect class="zone" x="' + z[0] + '" y="22" width="' + z[2] + '" height="396"/><text class="zl" x="' + (z[0] + 8) + '" y="36">' + z[1] + '</text>';
    });
    h += '<text class="zl" x="290" y="412">MONITORING</text>';
    EDGES.forEach(function (e) {
      h += '<line class="edge" x1="' + NODES[e[0]].x + '" y1="' + NODES[e[0]].y + '" x2="' + NODES[e[1]].x + '" y2="' + NODES[e[1]].y + '"/>';
    });
    h += '<g id="paths"></g>';
    Object.keys(NODES).forEach(function (id) {
      var n = NODES[id];
      h += '<g class="nd" id="nd-' + id + '" data-id="' + id + '" tabindex="0" role="button" aria-label="' + esc(n.l) + '">' +
        '<rect x="' + (n.x - NW / 2) + '" y="' + (n.y - NH / 2) + '" width="' + NW + '" height="' + NH + '"/>' +
        '<text class="l" x="' + n.x + '" y="' + (n.y - 2) + '">' + esc(n.l) + '</text>' +
        '<text class="s" x="' + n.x + '" y="' + (n.y + 13) + '">' + esc(n.s) + '</text>' +
        '<g class="badge" id="bd-' + id + '"><rect x="' + (n.x + NW / 2 - 30) + '" y="' + (n.y - NH / 2 - 9) + '" width="36" height="16"/>' +
        '<text x="' + (n.x + NW / 2 - 12) + '" y="' + (n.y - NH / 2 + 3) + '" id="bt-' + id + '"></text></g></g>';
    });
    h += '<circle id="pkt" r="8" cx="0" cy="0" visibility="hidden"/>';
    $('pipe').innerHTML = h;
    var css = document.createElement('style');
    css.textContent = [
      '.term{background:#000;border:2px solid;border-color:#fff #404040 #404040 #fff;margin:8px 0 2px}',
      '.term-t{display:flex;justify-content:space-between;background:linear-gradient(90deg,#0a246a,#3a6ea5);color:#fff;font:bold 12px Tahoma,sans-serif;padding:3px 6px}',
      '#pl-term{margin:0;padding:8px 10px;height:200px;overflow:auto;background:#000;color:#c0c0c0;border:0;font:13px/1.45 "Lucida Console","Courier New",monospace;white-space:pre-wrap;word-break:break-all}',
      '#pl-term .tA{color:#ff7b7b}#pl-term .tV{color:#9ad99a}#pl-term .tH{color:#7cc8ff}#pl-term .tX{color:#fff;background:#8a1010;font-weight:bold}#pl-term .tOK{color:#fff;background:#1d6b2c}',
      '#pl-term .cur{display:inline-block;width:8px;height:14px;background:#c0c0c0;vertical-align:-2px;animation:plblink 1s steps(1) infinite}',
      '@keyframes plblink{50%{opacity:0}}',
      '#pl-prev ul{list-style:none;margin:0;padding:0}#pl-prev li{padding:6px 0;border-bottom:1px solid #b0aca0}',
      '#pl-prev .tag{display:inline-block;font-size:11px;padding:0 6px;margin-right:6px;border:1px solid #000;color:#fff}',
      '#pl-prev .tv{background:#1d6b2c}#pl-prev .tw{background:#0a246a}#pl-prev .th{background:#8a5a00}',
      '.rw-ov{position:fixed;inset:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;z-index:99}',
      '.rw-ov[hidden]{display:none}',
      '.rw{width:540px;max-width:94vw;background:#8b0000;color:#fff;border:2px solid;border-color:#ff8a8a #3a0000 #3a0000 #ff8a8a;box-shadow:3px 3px 0 #000;font:13px Tahoma,sans-serif}',
      '.rw-t{background:#3a0000;padding:4px 8px;font-weight:bold;display:flex;justify-content:space-between}',
      '.rw-b{padding:14px 16px;display:grid;grid-template-columns:64px 1fr;gap:12px}.rw-lock{font-size:52px;line-height:1}',
      '.rw h3{margin:0 0 8px;font-size:17px}.rw p{margin:6px 0}.rw code{background:#000;color:#ffd34d;border:1px solid #ff8a8a;padding:1px 6px}',
      '.rw-timer{font:bold 28px "Lucida Console",monospace;color:#ffd34d;margin:6px 0}',
      '.rw-sim{background:#ffffe1;color:#000;padding:10px 14px;border-top:2px solid #000;display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}'
    ].join('\n');
    document.head.appendChild(css);
    var cap = $('pl-cap'), card = cap.parentNode;
    var tw = document.createElement('div');
    tw.id = 'pl-termwrap'; tw.hidden = true;
    tw.innerHTML = '<div class=term><div class=term-t><span>Command Prompt (simulation)</span><span aria-hidden=true>_ &#9633; x</span></div>' +
      '<pre id=pl-term></pre></div><p class=muted style="margin:2px 0 8px">Simulated output only. None of these commands were run, and nothing on your laptop or in the vault was changed.</p>';
    card.insertBefore(tw, cap.nextSibling);
    var pv = document.createElement('div');
    pv.id = 'pl-prev'; pv.className = 'card'; pv.hidden = true;
    card.parentNode.insertBefore(pv, card.nextSibling);
    var ov = document.createElement('div');
    ov.className = 'rw-ov'; ov.id = 'pl-ransom'; ov.hidden = true;
    ov.innerHTML = '<div class=rw role=dialog aria-modal=true aria-labelledby=rw-h><div class=rw-t><span>Fee_Receipt.pdf.exe</span><span aria-hidden=true>x</span></div>' +
      '<div class=rw-b><div class=rw-lock aria-hidden=true>&#128274;</div><div><h3 id=rw-h>Your files have been encrypted</h3>' +
      '<p>Your documents, photos and SecureVault files can no longer be opened.</p>' +
      '<p>To get the key, send <b>0.05 BTC</b> to:<br><code>bc1q-EXAMPLE-ADDRESS-NOT-REAL</code></p>' +
      '<p>Time left before the key is destroyed:</p><div class=rw-timer id=rw-timer>71:59:59</div></div></div>' +
      '<div class=rw-sim><span><b>SIMULATION.</b> Nothing was encrypted. Never pay: restore from an offline backup instead.</span>' +
      '<button type=button id=rw-close>Close and see the recovery</button></div></div>';
    document.body.appendChild(ov);
    $('rw-close').addEventListener('click', closePop);
    ov.addEventListener('keydown', function (e) { if (e.key === 'Escape') closePop(); });
    Array.prototype.forEach.call($('pipe').querySelectorAll('.nd'), function (g) {
      function pick() { sel = g.getAttribute('data-id'); info(); render(); }
      g.addEventListener('click', pick);
      g.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
    });
    var groups = [], lib = '';
    FLOWS.forEach(function (f) { if (groups.indexOf(f.g) < 0) groups.push(f.g); });
    groups.forEach(function (g) {
      lib += '<h3>' + esc(g) + '</h3>';
      FLOWS.forEach(function (f, i) { if (f.g === g) lib += '<button type="button" data-f="' + i + '">' + esc(f.n) + '</button>'; });
    });
    $('pl-lib').innerHTML = lib;
    Array.prototype.forEach.call($('pl-lib').querySelectorAll('button'), function (b) {
      b.addEventListener('click', function () { choose(Number(b.getAttribute('data-f'))); });
    });
  }

  function choose(i) { cur = i; reset(); }
  function reset() { st = -1; u = 0; playing = false; done = false; popDone = false; hidePop(); render(); }
  function showPop() {
    popDone = true; popResume = playing; playing = false;
    var left = 72 * 3600 - 1;
    function tick() {
      var h = Math.floor(left / 3600), m = Math.floor(left % 3600 / 60), s = left % 60;
      $('rw-timer').textContent = [h, m, s].map(function (x) { return (x < 10 ? '0' : '') + x; }).join(':');
      left = Math.max(0, left - 1);
    }
    tick(); popTimer = setInterval(tick, 1000);
    $('pl-status').textContent = 'PAUSED'; $('pl-play').textContent = 'Resume';
    $('pl-ransom').hidden = false; $('rw-close').focus();
  }
  function hidePop() { clearInterval(popTimer); if ($('pl-ransom')) $('pl-ransom').hidden = true; }
  function closePop() { hidePop(); playing = popResume && !done; render(); $('pl-play').focus(); }
  function lineClass(l) {
    if (/REJECTED|ALERT|mismatch|ransom note|LOCKED|BANNED|DENIED|REFUSED|BROKEN|ENDED/.test(l)) return 'tX';
    if (/^Restored|  OK$/.test(l)) return 'tOK';
    if (/^C:\\SecureVault|^[<>]/.test(l)) return 'tH';
    if (/^\$|^C:\\|^\[sim\]|^\[mail\]|^invoice/.test(l)) return 'tA';
    return 'tV';
  }
  function drawTerm(f) {
    var html = '', k, frac, n, lines;
    if (st < 0) html = '<span class=tV>Press Play to run the simulation.</span>\n';
    for (k = 0; k <= st; k++) {
      lines = f.term[k] || [];
      frac = k < st || reduce ? 1 : Math.min(1, u / (DWELL * 0.8));
      n = Math.floor(lines.join('\n').length * frac);
      lines.forEach(function (l) {
        if (n <= 0) return;
        var take = l.slice(0, n); n -= l.length + 1;
        html += '<span class=' + lineClass(l) + '>' + esc(take) + '</span>' + (take.length === l.length ? '\n' : '');
      });
    }
    html += '<span class=cur></span>';
    if (html !== termHtml) { termHtml = html; $('pl-term').innerHTML = html; $('pl-term').scrollTop = $('pl-term').scrollHeight; }
  }
  function drawPrevent(f) {
    var show = !!f.prevent && st >= f.s.length - 1, pv = $('pl-prev');
    pv.hidden = !show;
    if (!show) return;
    var tags = { v: ['tv', 'In SecureVault'], w: ['tw', 'On your laptop'], h: ['th', 'Habit / response'] };
    pv.innerHTML = '<h2>Preventive measures: ' + esc(f.n) + '</h2><ul>' + f.prevent.map(function (p) {
      return '<li><span class="tag ' + tags[p[2]][0] + '">' + tags[p[2]][1] + '</span><b>' + esc(p[0]) + '.</b> ' + esc(p[1]) + '</li>';
    }).join('') + '</ul>';
  }
  function kind(i) { return FLOWS[cur].s[i][3] || ''; }
  function isAttack() { return FLOWS[cur].s.some(function (x) { return x[3] === 'a'; }); }

  function render() {
    var f = FLOWS[cur], n = f.s.length, started = st >= 0, i, id;
    // boxes
    Object.keys(NODES).forEach(function (id) {
      var c = 'nd', nums = [], state = '';
      f.s.forEach(function (x, k) {
        if (x[0] !== id) return;
        nums.push(k + 1);
        if (k <= st && state !== 'safe') state = x[3] === 'a' ? 'hit' : x[3] === 'b' ? 'safe' : 'good';
      });
      if (id === sel) c += ' sel';
      if (state) c += ' ' + state; else if (nums.length && !started) c += ' surface';
      $('nd-' + id).setAttribute('class', c);
      $('bd-' + id).setAttribute('visibility', nums.length ? 'visible' : 'hidden');
      $('bt-' + id).textContent = nums.join('·');
    });
    // travelled path and packet
    var ph = '', px = 0, py = 0;
    if (started) {
      for (i = 1; i <= st; i++) {
        var a = pos(f.s[i - 1][0]), b = pos(f.s[i][0]), k = i === st ? Math.min(1, u) : 1;
        if (a[0] !== b[0] || a[1] !== b[1]) {
          ph += '<line class="' + (kind(i) === 'a' ? 'apath' : 'gpath') + '" x1="' + a[0] + '" y1="' + a[1] + '" x2="' + (a[0] + (b[0] - a[0]) * k) + '" y2="' + (a[1] + (b[1] - a[1]) * k) + '"/>';
        }
        if (i === st) { px = a[0] + (b[0] - a[0]) * k; py = a[1] + (b[1] - a[1]) * k; }
      }
      var here = pos(f.s[st][0]);
      if (st === 0) { px = here[0]; py = here[1]; }
      var park = Math.max(0, Math.min(1, (u - 1) / 0.3));        // after arriving, slide to the box's corner so the label stays readable
      px += (here[0] - NW / 2 - px) * park; py += (here[1] - NH / 2 - py) * park;
    }
    $('paths').innerHTML = ph;
    var pk = $('pkt');
    pk.setAttribute('visibility', started ? 'visible' : 'hidden');
    pk.setAttribute('cx', px); pk.setAttribute('cy', py);
    pk.setAttribute('class', started && kind(st) === 'a' ? 'bad' : 'ok');
    // caption
    var cap = $('pl-cap');
    if (!started) {
      cap.className = 'cap';
      cap.innerHTML = '<b>Ready: ' + esc(f.n) + '.</b> The numbered tags show the route: ' +
        f.s.map(function (x, k) { return '<b>' + (k + 1) + '</b> ' + esc(NODES[x[0]].l); }).join(' &rarr; ') + '. Press Play.';
    } else {
      var s = f.s[st], kd = kind(st);
      cap.className = 'cap' + (kd === 'a' ? ' bad' : kd === 'b' || kd === 'r' ? ' good' : '');
      cap.innerHTML = '<b>' + (kd === 'b' ? 'STOPPED HERE &middot; ' : '') + 'Stage ' + (st + 1) + ' of ' + n + ' &middot; ' + esc(NODES[s[0]].l) +
        ' <span class="chip">' + esc(NODES[s[0]].z) + '</span></b><br>' + esc(s[1]) + (s[2] ? '<br><span class="note">Why it matters: ' + esc(s[2]) + '</span>' : '');
    }
    var blocked = started && f.s.slice(0, st + 1).some(function (x) { return x[3] === 'b'; });
    $('pl-status').textContent = !started ? 'READY' : done ? (isAttack() ? 'ATTACK STOPPED' : 'COMPLETE') : blocked ? 'CONTAINED' : playing ? 'RUNNING' : 'PAUSED';
    $('pl-title').textContent = (isAttack() ? 'Where the attack is stopped: ' : 'How it works: ') + f.n;
    $('pl-play').textContent = playing ? 'Pause' : done ? 'Replay' : started ? 'Resume' : 'Play';
    $('pl-next').disabled = done;
    // step log
    var log = '';
    for (i = 0; i <= st; i++) {
      var x = f.s[i], kk = x[3] || '';
      log += '<li class="' + (kk === 'a' ? 'la' : kk === 'b' ? 'lb' : kk === 'r' ? 'lr' : '') + '"><b>' + esc(NODES[x[0]].l) + ':</b> ' + esc(x[1]) +
        (x[2] ? '<br><span class="note">' + esc(x[2]) + '</span>' : '') + '</li>';
    }
    $('pl-log').innerHTML = log || '<li class="muted">Press Play, or Next stage to go one step at a time.</li>';
    if (st >= 0) $('pl-log').scrollTop = $('pl-log').scrollHeight;
    Array.prototype.forEach.call($('pl-lib').querySelectorAll('button'), function (b, k) { b.className = k === cur ? 'on' : ''; });
    $('pl-termwrap').hidden = !f.term;
    if (f.term) drawTerm(f); else termHtml = '';
    drawPrevent(f);
    if (f.pop != null && st === f.pop && !popDone && u >= 1) showPop();
  }

  function info() {
    if (!sel) { $('pl-info').innerHTML = '<p class="muted">Click any box in the diagram to see what it does, what it holds and how it is protected.</p>'; return; }
    var n = NODES[sel], hits = [];
    FLOWS.forEach(function (f, i) { if (f.s.some(function (x) { return x[0] === sel; })) hits.push(i); });
    $('pl-info').innerHTML = '<p><b>' + esc(n.l) + '</b> <span class="chip">' + esc(n.z) + '</span></p><table>' +
      '<tr><th>Does</th><td>' + esc(n.what) + '</td></tr><tr><th>Holds</th><td>' + esc(n.holds) + '</td></tr>' +
      '<tr><th>Protected by</th><td>' + esc(n.guard) + '</td></tr></table><p>Appears in:</p><p>' +
      hits.map(function (i) { return '<button type="button" class="sm" data-go="' + i + '">' + esc(FLOWS[i].n) + '</button>'; }).join(' ') + '</p>';
    Array.prototype.forEach.call($('pl-info').querySelectorAll('[data-go]'), function (b) {
      b.addEventListener('click', function () { choose(Number(b.getAttribute('data-go'))); });
    });
  }

  function advance() {                       // move to the next stage, or finish
    var n = FLOWS[cur].s.length;
    if (st >= n - 1) { done = true; playing = false; return false; }
    st++; u = reduce ? 1.3 : st === 0 ? 1 : 0;
    return true;
  }

  function loop(ts) {
    var dt = last == null ? 0 : Math.min(0.1, (ts - last) / 1000); last = ts;
    if (playing) {
      u += dt * 1.1 * speed;
      if (u >= DWELL) {
        if ($('pl-hold').checked && st < FLOWS[cur].s.length - 1) playing = false;
        else advance();
      }
      render();
    }
    requestAnimationFrame(loop);
  }

  $('pl-play').addEventListener('click', function () {
    if (done) { reset(); }
    if (playing) { playing = false; }
    else { if (st < 0 || u >= DWELL) advance(); playing = !done; }
    render();
  });
  $('pl-next').addEventListener('click', function () { playing = false; if (advance()) u = DWELL; render(); });
  $('pl-reset').addEventListener('click', reset);
  $('pl-speed').addEventListener('click', function () { speed = speed === 4 ? 1 : speed * 2; $('pl-speed').textContent = speed + '×'; });

  build(); info(); render(); requestAnimationFrame(loop);
})();
