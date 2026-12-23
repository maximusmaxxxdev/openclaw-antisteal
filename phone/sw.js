"use strict";
// Keycard service worker (dummy build).
//
// A push payload may carry ONLY {card_id, url} — the card id and its
// same-origin link. This worker shows a generic notification (never any
// card content; the action exists only inside the encrypted envelope)
// and, on tap, focuses the open Keycard window or opens the link.

var CARD_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

self.addEventListener("install", function (event) {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", function (event) {
  event.waitUntil(self.clients.claim());
});

function urlForCardId(cardId) {
  return CARD_ID_RE.test(cardId || "") ? "/?card_id=" + cardId : "/";
}

self.addEventListener("push", function (event) {
  var data = {};
  try {
    data = event.data && event.data.json ? event.data.json() : {};
  } catch (err) {
    data = {};
  }
  var cardId = data && typeof data.card_id === "string" ? data.card_id : "";
  var url = urlForCardId(cardId);
  // `url` in the payload is honoured only when it is exactly the
  // same-origin link for that same card id; anything else falls back.
  if (data && data.url === url && CARD_ID_RE.test(cardId)) {
    // keep the derived url
  } else {
    url = urlForCardId(cardId);
  }
  event.waitUntil(
    self.registration.showNotification("Encrypted Approval Cards", {
      body: "New approval card — tap to open it.",
      icon: "/icon-192.png",
      badge: "/icon-192.png",
      tag: cardId ? "eac-card-" + cardId : "eac-card",
      data: { card_id: cardId, url: url },
    })
  );
});

self.addEventListener("notificationclick", function (event) {
  event.notification.close();
  var target = (event.notification.data && event.notification.data.url) || "/";
  if (target.charAt(0) !== "/" || target.charAt(1) === "/") target = "/";
  event.waitUntil(
    self.clients
      .matchAll({ type: "window", includeUncontrolled: true })
      .then(function (clients) {
        for (var i = 0; i < clients.length; i += 1) {
          var client = clients[i];
          if ("focus" in client) {
            var cardId = event.notification.data && event.notification.data.card_id;
            if (client.postMessage && cardId) client.postMessage({ type: "keycard-card", card_id: cardId });
            var focused = client.focus();
            var nav = client.navigate ? client.navigate(target) : focused;
            return Promise.resolve(nav).catch(function () { return focused; });
          }
        }
        if (self.clients.openWindow) return self.clients.openWindow(target);
        return undefined;
      })
  );
});

self.addEventListener("pushsubscriptionchange", function (event) {
  // Best effort: re-subscribe with the same VAPID key and re-register
  // the new endpoint with the server. Never carries any card content.
  var oldSub = event.oldSubscription;
  var applicationServerKey = oldSub && oldSub.options ? oldSub.options.applicationServerKey : null;
  if (!applicationServerKey || !self.registration.pushManager) return;
  event.waitUntil(
    self.registration.pushManager
      .subscribe({ userVisibleOnly: true, applicationServerKey: applicationServerKey })
      .then(function (sub) {
        return fetch("/push/subscriptions", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(sub.toJSON()),
        });
      })
      .catch(function () { return undefined; })
  );
});
