/* Proof-of-work puzzle shown after repeated failed sign-ins from one address.
   The browser finds a number whose SHA-256 hash (with the server's challenge) starts with enough zero bits.
   A person barely notices the second or two; a password-guessing tool is slowed down for every attempt. */
(function () {
  'use strict';
  var form = document.querySelector('form[data-pow]');
  if (!form || !window.crypto || !crypto.subtle) return;
  var bits = Number(form.getAttribute('data-pow')), ch = form.querySelector('[name=pow_ch]').value;
  var msg = document.getElementById('pow-msg'), busy = false;
  function zeroBits(buf) {
    var b = new Uint8Array(buf), n = 0;
    for (var i = 0; i < b.length; i++) {
      if (b[i] === 0) { n += 8; continue; }
      for (var m = 128; m && !(b[i] & m); m >>= 1) n++;
      break;
    }
    return n;
  }
  form.addEventListener('submit', function (ev) {
    if (form.querySelector('[name=pow_sol]').value) return;
    ev.preventDefault();
    if (busy) return;
    busy = true;
    if (msg) msg.textContent = 'Checking this browser (a second or two)...';
    var enc = new TextEncoder(), i = 0;
    (function batch() {
      var tries = [];
      for (var k = 0; k < 512; k++, i++) tries.push(crypto.subtle.digest('SHA-256', enc.encode(ch + ':' + i)));
      Promise.all(tries).then(function (hs) {
        for (var k = 0; k < hs.length; k++) {
          if (zeroBits(hs[k]) >= bits) {
            form.querySelector('[name=pow_sol]').value = String(i - hs.length + k);
            if (msg) msg.textContent = 'Done.';
            form.submit();
            return;
          }
        }
        batch();
      });
    })();
  });
})();
