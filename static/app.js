// neat.adversaries chair app: copy buttons and notifications. Served from /chair/app.js.
(function () {
  document.querySelectorAll('.copybtn').forEach(function (b) {
    b.addEventListener('click', function () {
      var t = b.previousElementSibling; t.select();
      (navigator.clipboard ? navigator.clipboard.writeText(t.value) : Promise.reject())
        .catch(function () { document.execCommand('copy'); });
      b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500);
    });
  });

  // Attachments: phone photos (often HEIC and 4000+ px) become JPEGs of at most 2048 px before upload,
  // so every model can read them and they upload fast on cellular. Small PNG/JPEG/GIF/WebP go as-is.
  var KEEP = /^image\/(png|jpeg|gif|webp)$/;
  var MAX = 2048;
  var shrink = function (file) {
    if (!/^image\//.test(file.type) && !/\.(heic|heif)$/i.test(file.name)) return Promise.resolve(file);
    if (KEEP.test(file.type) && file.size < 1.5 * 1024 * 1024) return Promise.resolve(file);
    var url = URL.createObjectURL(file);
    return new Promise(function (ok, bad) {
      var img = new Image();
      img.onload = function () {
        var k = Math.min(1, MAX / Math.max(img.naturalWidth, img.naturalHeight));
        var c = document.createElement('canvas');
        c.width = Math.round(img.naturalWidth * k); c.height = Math.round(img.naturalHeight * k);
        c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
        URL.revokeObjectURL(url);
        c.toBlob(function (b) {
          if (!b) return bad(new Error("Couldn't read " + file.name));
          ok(new File([b], file.name.replace(/\.[^.]+$/, '') + '.jpg', { type: 'image/jpeg' }));
        }, 'image/jpeg', 0.88);
      };
      img.onerror = function () { URL.revokeObjectURL(url); bad(new Error("Couldn't read " + file.name)); };
      img.src = url;
    });
  };
  // One tap, one submit: buttons lock right after the form is sent (not before, or the clicked
  // button's value would be left out).
  document.querySelectorAll('form[method=post]').forEach(function (form) {
    form.addEventListener('submit', function () {
      setTimeout(function () { form.querySelectorAll('button').forEach(function (b) { b.disabled = true; }); }, 0);
    });
  });
  document.querySelectorAll('form[enctype="multipart/form-data"]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
      var input = form.querySelector('input[type=file]');
      if (!input || !input.files.length) return;          // nothing attached: normal submit
      e.preventDefault();
      var btns = form.querySelectorAll('button'); btns.forEach(function (b) { b.disabled = true; });
      var sub = e.submitter;
      var note = document.createElement('p'); note.textContent = 'Uploading…'; form.appendChild(note);
      Promise.all(Array.prototype.map.call(input.files, shrink)).then(function (files) {
        var fd = new FormData(form);
        fd.delete('files');
        files.forEach(function (f) { fd.append('files', f, f.name); });
        if (sub && sub.name) fd.append(sub.name, sub.value);
        return fetch(form.action, { method: 'POST', body: fd, credentials: 'same-origin' });
      }).then(function (r) {
        if (r.redirected) { window.location.href = r.url; return; }
        return r.text().then(function (html) { document.open(); document.write(html); document.close(); });
      }).catch(function (err) {
        note.textContent = err.message + ' Nothing was saved.';
        btns.forEach(function (b) { b.disabled = false; });
      });
    });
  });

  var box = document.getElementById('push');
  if (!box) return;
  var say = function (t) { document.getElementById('push-status').textContent = t; };
  var standalone = window.navigator.standalone || window.matchMedia('(display-mode: standalone)').matches;
  var ok = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  var on = document.getElementById('push-on'), test = document.getElementById('push-test');
  if (!ok) {
    say(standalone ? "This browser can't do notifications." :
      'To get notifications: Share → Add to Home Screen, then open neat.adversaries from the icon.');
    on.hidden = true; return;
  }
  navigator.serviceWorker.register('/sw.js', { scope: '/' });
  var key = function (s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/'); s += '='.repeat((4 - s.length % 4) % 4);
    var r = atob(s), a = new Uint8Array(r.length); for (var i = 0; i < r.length; i++) a[i] = r.charCodeAt(i); return a;
  };
  var post = function (url, body) {
    body.csrf = box.dataset.csrf;
    return fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body) }).then(function (r) { if (!r.ok) throw new Error('server said ' + r.status); return r.json(); });
  };
  if (Notification.permission === 'granted') {
    navigator.serviceWorker.ready.then(function (reg) { return reg.pushManager.getSubscription(); })
      .then(function (sub) { if (sub) { say('Notifications are on for this phone.'); on.hidden = true; test.hidden = false; } });
  }
  on.addEventListener('click', function () {
    Notification.requestPermission().then(function (p) {   // must be first: it needs the tap
      if (p !== 'granted') throw new Error('Notifications were not allowed. Turn them on in Settings → Notifications.');
      return navigator.serviceWorker.ready;
    }).then(function (reg) {
      return reg.pushManager.getSubscription().then(function (s) {
        return s || reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key(box.dataset.key) });
      });
    }).then(function (sub) { return post('/chair/push/subscribe', { sub: sub.toJSON() }); })
      .then(function () { say('Notifications are on for this phone.'); on.hidden = true; test.hidden = false; })
      .catch(function (e) { say(e.message); });
  });
  test.addEventListener('click', function () {
    post('/chair/push/test', {}).then(function (r) { say(r.sent ? 'Sent. It should arrive in a few seconds.' : 'No device took it. Try turning notifications on again.'); })
      .catch(function (e) { say(e.message); });
  });
})();
