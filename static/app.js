/* Adds a Show / Hide button to every password box, so you can check what you typed. */
(function () {
  'use strict';
  Array.prototype.forEach.call(document.querySelectorAll('input[type=password]'), function (inp) {
    var row = document.createElement('span'), btn = document.createElement('button');
    row.className = 'pwrow';
    btn.type = 'button'; btn.className = 'sm'; btn.textContent = 'Show'; btn.setAttribute('aria-pressed', 'false');
    btn.setAttribute('aria-label', 'Show what was typed');
    inp.parentNode.insertBefore(row, inp); row.appendChild(inp); row.appendChild(btn);
    function set(show) {
      inp.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Hide' : 'Show'; btn.setAttribute('aria-pressed', String(show));
    }
    btn.addEventListener('click', function () { set(inp.type === 'password'); inp.focus(); });
    if (inp.form) inp.form.addEventListener('submit', function () { set(false); });   // never submit or cache it as plain text
  });
})();

/* Print / Save as PDF button on the Reports pages (inline scripts are blocked by the Content-Security-Policy). */
(function () {
  'use strict';
  Array.prototype.forEach.call(document.querySelectorAll('[data-print]'), function (b) {
    b.addEventListener('click', function () { window.print(); });
  });
})();
