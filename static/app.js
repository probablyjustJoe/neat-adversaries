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
