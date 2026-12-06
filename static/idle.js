/* Idle sign-out: after 10 minutes without mouse or keyboard activity the session ends.
   One minute before, a warning offers "Stay signed in". The server enforces the same limit on its own;
   this script only makes it visible and keeps the server informed while you are active. */
(function () {
  'use strict';
  var el = document.getElementById('sv-idle');
  if (!el) return;
  var IDLE = Number(el.getAttribute('data-idle')) * 1000, WARN = 60000, csrf = el.getAttribute('data-csrf');
  var last = Date.now(), lastPing = Date.now(), box = null, gone = false;

  var st = document.createElement('style');
  st.textContent = [
    '#sv-clock{position:fixed;right:10px;bottom:10px;z-index:50;background:#d4d0c8;color:#000;font:12px Tahoma,sans-serif;',
    'padding:4px 10px;border:2px solid;border-color:#fff #404040 #404040 #fff;box-shadow:1px 1px 0 #000}',
    '#sv-clock.warn{background:#ffe08a}#sv-clock.crit{background:#e04f4f;color:#fff}',
    '.idle-ov{position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;z-index:98}',
    '.idle-win{width:380px;max-width:92vw;background:#d4d0c8;border:2px solid;border-color:#fff #404040 #404040 #fff;box-shadow:2px 2px 0 #000;font:13px Tahoma,sans-serif}',
    '.idle-t{background:linear-gradient(90deg,#0a246a,#3a6ea5);color:#fff;font-weight:bold;padding:4px 8px}',
    '.idle-b{padding:14px 16px;display:flex;gap:14px;align-items:center}.idle-b .ic{font-size:36px}',
    '.idle-n{font:bold 26px "Lucida Console",monospace;color:#a01818}',
    '.idle-btns{text-align:right;padding:0 16px 14px}.idle-btns button{margin-left:6px;min-width:110px}'
  ].join('');
  document.head.appendChild(st);
  var clock = document.createElement('div');
  clock.id = 'sv-clock';
  clock.setAttribute('role', 'status');
  document.body.appendChild(clock);

  function fmt(s) { var m = Math.floor(s / 60), r = s % 60; return m + ':' + (r < 10 ? '0' : '') + r; }
  function signOut() {
    if (gone) return;
    gone = true;
    location.href = '/login?reason=idle';
  }
  function ping() {
    lastPing = Date.now();
    fetch('/session/ping', { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': csrf } })
      .then(function (r) { if (r.status !== 200) signOut(); })
      .catch(function () { /* offline: the server will decide */ });
  }
  function hide() { if (box) { box.remove(); box = null; } }
  function stay() { last = Date.now(); hide(); ping(); }
  function show(left) {
    if (!box) {
      box = document.createElement('div');
      box.className = 'idle-ov';
      box.innerHTML = '<div class=idle-win role=alertdialog aria-labelledby=idle-h><div class=idle-t id=idle-h>Are you still there?</div>' +
        '<div class=idle-b><div class=ic aria-hidden=true>&#9203;</div><div>For your security you will be signed out in' +
        '<div class=idle-n id=idle-n></div>because nothing has happened for a while.</div></div>' +
        '<div class=idle-btns><button type=button id=idle-out>Sign out now</button><button type=button id=idle-stay>Stay signed in</button></div></div>';
      document.body.appendChild(box);
      box.querySelector('#idle-stay').addEventListener('click', stay);
      box.querySelector('#idle-out').addEventListener('click', signOut);
      box.querySelector('#idle-stay').focus();
    }
    box.querySelector('#idle-n').textContent = fmt(left);
  }
  function activity() {
    if (box) return;                                  // while the warning is up, only the button counts
    last = Date.now();
    if (Date.now() - lastPing > 20000) ping();       // keep the server's idle timer in step
  }
  ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart', 'wheel'].forEach(function (e) {
    window.addEventListener(e, activity, { passive: true });
  });
  function tick() {
    var left = Math.max(0, Math.ceil((IDLE - (Date.now() - last)) / 1000));
    clock.textContent = '🔒 Auto sign-out in ' + fmt(left);
    clock.className = left <= 60 ? 'crit' : left <= 180 ? 'warn' : '';
    if (left <= 0) signOut();
    else if (left * 1000 <= WARN) show(left);
  }
  tick();
  setInterval(tick, 1000);
})();
