(function () {
  var form = document.getElementById('upform');
  if (!form || !window.FormData) return;
  var MIN_MS = 2500;   // keep the dialog visible long enough to see, even for tiny files

  var css = `
  .cp-ov{position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;z-index:99}
  .cp-win{width:430px;max-width:94vw;background:#d4d0c8;color:#000;font:12px Tahoma,Verdana,sans-serif;
    border:2px solid;border-color:#fff #404040 #404040 #fff;box-shadow:2px 2px 0 #000}
  .cp-title{background:linear-gradient(90deg,#0a246a,#3a6ea5);color:#fff;font-weight:bold;padding:4px 6px;
    display:flex;justify-content:space-between;align-items:center}
  .cp-x{width:18px;height:16px;background:#d4d0c8;color:#000;border:1px solid;border-color:#fff #404040 #404040 #fff;
    font:bold 11px/13px Tahoma,sans-serif;text-align:center;cursor:pointer;padding:0;border-radius:0}
  .cp-body{padding:14px 16px 12px}
  .cp-stage{position:relative;height:56px;margin:0 0 6px 8px;width:300px}
  .cp-folder{position:absolute;top:18px;width:38px;height:26px;background:#f5d96b;border:1px solid #8a6d1a;border-radius:1px 3px 2px 2px}
  .cp-folder:before{content:"";position:absolute;left:-1px;top:-7px;width:16px;height:6px;background:#f5d96b;
    border:1px solid #8a6d1a;border-bottom:0;border-radius:3px 3px 0 0}
  .cp-folder:after{content:"";position:absolute;left:-1px;right:-5px;bottom:-1px;height:19px;background:#fbe98e;
    border:1px solid #8a6d1a;transform:skewX(-14deg);transform-origin:bottom left}
  .cp-folder.to{left:250px}.cp-folder.to:after{display:none}
  .cp-paper{position:absolute;left:30px;top:10px;width:12px;height:15px;background:#fff;border:1px solid #555;
    animation:cp-fly 1.4s linear infinite}
  .cp-paper:before{content:"";position:absolute;left:2px;right:2px;top:3px;height:1px;background:#999;box-shadow:0 3px #999,0 6px #999}
  @keyframes cp-fly{0%{transform:translate(0,4px) rotate(-12deg);opacity:0}8%{opacity:1}
    50%{transform:translate(112px,-12px) rotate(8deg)}92%{opacity:1}
    100%{transform:translate(224px,6px) rotate(24deg);opacity:0}}
  .cp-name,.cp-route{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin:2px 0}
  .cp-row{display:flex;gap:14px;align-items:flex-end;margin-top:10px}
  .cp-left{flex:1;min-width:0}
  .cp-bar{height:14px;background:#fff;border:1px solid;border-color:#808080 #fff #fff #808080;padding:1px}
  .cp-fill{height:100%;width:0;background:repeating-linear-gradient(90deg,#1c3fb7 0 8px,transparent 8px 10px)}
  .cp-eta{margin-top:6px;white-space:normal}
  .cp-btn{min-width:80px;padding:4px 10px;background:#d4d0c8;color:#000;font:12px Tahoma,sans-serif;border-radius:0;
    border:2px solid;border-color:#fff #404040 #404040 #fff;cursor:pointer;outline:1px solid #000}
  .cp-btn:active{border-color:#404040 #fff #fff #404040}
  .cp-done .cp-paper{display:none}`;
  var st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);

  function eta(sec) {
    if (!isFinite(sec) || sec < 0) return 'Calculating time remaining...';
    if (sec >= 90) return Math.round(sec / 60) + ' Minutes Remaining';
    var n = Math.max(1, Math.ceil(sec));
    return n + (n === 1 ? ' Second Remaining' : ' Seconds Remaining');
  }

  form.addEventListener('submit', function (ev) {
    var input = form.querySelector('input[type=file]');
    var file = input && input.files[0];
    if (!file) return;
    ev.preventDefault();

    var ov = document.createElement('div'); ov.className = 'cp-ov';
    ov.innerHTML =
      '<div class="cp-win" role="dialog" aria-label="Copying"><div class="cp-title"><span>Copying...</span>' +
      '<button type="button" class="cp-x" aria-label="Cancel">x</button></div><div class="cp-body">' +
      '<div class="cp-stage"><div class="cp-folder"></div><div class="cp-paper"></div><div class="cp-folder to"></div></div>' +
      '<div class="cp-name"></div><div class="cp-route">From \'My Laptop\' to \'SecureVault\'</div>' +
      '<div class="cp-row"><div class="cp-left"><div class="cp-bar"><div class="cp-fill"></div></div>' +
      '<div class="cp-eta">Calculating time remaining...</div></div>' +
      '<button type="button" class="cp-btn">Cancel</button></div></div></div>';
    document.body.appendChild(ov);
    var win = ov.querySelector('.cp-win'), fill = ov.querySelector('.cp-fill'), etaEl = ov.querySelector('.cp-eta'),
        btn = ov.querySelector('.cp-btn'), x = ov.querySelector('.cp-x');
    ov.querySelector('.cp-name').textContent = file.name;

    var start = Date.now(), real = 0, done = false, failed = null;
    var xhr = new XMLHttpRequest();
    xhr.open('POST', form.action);
    xhr.setRequestHeader('X-Requested-With', 'vault-upload');
    xhr.upload.onprogress = function (e) { if (e.lengthComputable) real = e.loaded / e.total; };
    xhr.onload = function () {
      if (xhr.status === 204 || xhr.status === 200) { real = 1; done = true; }
      else failed = xhr.status === 422 ? (xhr.responseText || 'This file was not accepted.')
                  : xhr.status === 413 ? 'File too large. The limit is 100 MB.'
                  : xhr.status === 403 ? 'Session expired. Reload the page and sign in again.'
                  : 'Upload failed (error ' + xhr.status + ').';
    };
    xhr.onerror = function () { failed = 'Upload failed. The file may be over 100 MB, or the server stopped.'; };

    function close() { clearInterval(timer); ov.remove(); }
    function cancel() { xhr.abort(); close(); }
    btn.onclick = cancel; x.onclick = cancel;

    var timer = setInterval(function () {
      if (failed) {
        clearInterval(timer); win.classList.add('cp-done');
        etaEl.textContent = failed; btn.textContent = 'Close'; btn.onclick = close; x.onclick = close;
        return;
      }
      var el = Date.now() - start, shown = Math.min(real, el / MIN_MS);
      fill.style.width = (shown * 100).toFixed(1) + '%';
      if (shown >= 1 && done) { clearInterval(timer); location.href = '/dashboard'; return; }
      if (real >= 1 && shown >= 1) etaEl.textContent = 'Encrypting...';
      else if (shown > 0.03) etaEl.textContent = eta(el * (1 - shown) / shown / 1000);
    }, 80);

    xhr.send(new FormData(form));
  });
})();
