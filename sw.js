// Chai Live service worker — caches the app shell so the installed app
// loads fast. API calls (/api/*) and socket.io traffic are NEVER cached.
const CACHE_NAME = "chai-live-v130"; // V135: bump so the installed PWA picks up V135 on first reopen (V134's v129 cache would keep serving V134)
const SHELL = [
  "/",
  "/index.html",
  "/manifest.webmanifest",
  "/icon-192.png",
  "/icon-512.png",
  "/icon-180.png",
  "/favicon.ico"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  const url = new URL(event.request.url);
  // Same-origin only; API + socket.io always go to the network.
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/socket.io/")) return;
  event.respondWith(
    caches.match(event.request).then((cached) => {
      const fetchPromise = fetch(event.request)
        .then((res) => {
          if (res && res.status === 200 && SHELL.indexOf(url.pathname) !== -1) {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
          }
          return res;
        })
        .catch(() => cached);
      return cached || fetchPromise;
    })
  );
});

// ===== V99: Firebase Cloud Messaging — background push (web/PWA only) =====
// Guarded at every step: if the CDN is unreachable or Firebase is not
// configured, the service worker still installs and the app shell still
// caches normally. The Firebase handler is the ONLY notification shower —
// no second raw "push" listener, so notifications are never shown twice.
var v99PushReady = false;
try {
  importScripts("https://www.gstatic.com/firebasejs/10.14.1/firebase-app-compat.js");
  importScripts("https://www.gstatic.com/firebasejs/10.14.1/firebase-messaging-compat.js");
} catch (e) { /* CDN unreachable — push stays off, caching unaffected */ }
function v99SetupPush() {
  if (v99PushReady) return;
  try {
    if (typeof firebase === "undefined" || !firebase.messaging) return;
    fetch("/api/app-config").then(function (r) { return r.json(); }).then(function (d) {
      var fb = d && d.config && d.config.firebase;
      if (!fb || !fb.apiKey || !fb.projectId) return;
      try {
        if (!firebase.apps || firebase.apps.length === 0) {
          firebase.initializeApp({ apiKey: fb.apiKey, authDomain: fb.authDomain || "", projectId: fb.projectId, messagingSenderId: fb.messagingSenderId, appId: fb.appId });
        }
        var messaging = firebase.messaging();
        messaging.onBackgroundMessage(function (payload) {
          var n = (payload && payload.notification) || {};
          var data = (payload && payload.data) || {};
          var title = n.title || "Chai Live";
          var body = n.body || "";
          var link = data.actionLink || "/";
          self.registration.showNotification(title, {
            body: body,
            icon: n.icon || "/icon-192.png",
            badge: "/icon-192.png",
            tag: data.campaignId || "chai-live",
            data: { link: link, campaignId: data.campaignId || "" }
          });
        });
        v99PushReady = true;
      } catch (e) { /* Firebase init failed — push stays off */ }
    }).catch(function () { /* app-config unreachable — push stays off */ });
  } catch (e) { /* never break the worker */ }
}
v99SetupPush();

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  var link = (event.notification.data && event.notification.data.link) || "/";
  var url = link.charAt(0) === "#" ? self.location.origin + "/" + link : link;
  event.waitUntil(
    clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (var i = 0; i < list.length; i++) {
        if (list[i].url.indexOf(self.location.origin) === 0) {
          list[i].focus();
          if (list[i].url !== url && typeof list[i].navigate === "function") {
            try { list[i].navigate(url); } catch (e) {}
          }
          return;
        }
      }
      return clients.openWindow(url);
    })
  );
});
