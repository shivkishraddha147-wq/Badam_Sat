/*
  House of Games: phone notifications (separate module).
  Works with the Cloudflare Worker in /worker. Until PUSH_URL below is filled in, this file does nothing
  and the app behaves exactly as before.
*/
(function () {
  "use strict";
  var PUSH_URL = "https://hog-push.gappagames147.workers.dev";
  var VAPID_PUBLIC = "BHyakvEuTHgGt6UMo5PF4JDlf1LeqJzgpwJzvnETrApjUMdIaKbVRuNlfhhg-LTdiLmhF0LwwMd-J_C_ZhL9hVk";

  var ls = {
    get: function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set: function (k, v) { try { if (v == null) localStorage.removeItem(k); else localStorage.setItem(k, v); } catch (e) {} }
  };
  var supported = function () { return "serviceWorker" in navigator && "PushManager" in window && "Notification" in window; };
  var uid = function () { var u = window.HG && window.HG.user; return u ? u.uid : null; };
  var flag = function () { return "bs_push_" + uid(); };
  var u8 = function (s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; var r = atob(s), o = new Uint8Array(r.length); for (var i = 0; i < r.length; i++) o[i] = r.charCodeAt(i); return o; };

  async function post(path, body) {
    var token = await window.HG.idToken();
    var r = await fetch(PUSH_URL + path, { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + token }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error("push " + r.status);
    return r.json();
  }
  async function getSub(create) {
    var reg = await navigator.serviceWorker.ready;
    var sub = await reg.pushManager.getSubscription();
    if (!sub && create) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: u8(VAPID_PUBLIC) });
    return sub;
  }
  // tell the Worker about this phone, only when something changed (saves writes)
  async function register(sub) {
    var key = uid() + "|" + sub.endpoint;
    if (ls.get("bs_pushep") === key) return;
    await post("/subscribe", { subscription: sub.toJSON() });
    ls.set("bs_pushep", key);
  }

  var recent = {};
  var API = {
    ready: function () { return !!PUSH_URL && supported() && !!uid(); },
    state: function () {
      if (!API.ready()) return "off";
      if (Notification.permission === "denied") return "blocked";
      return Notification.permission === "granted" && ls.get(flag()) === "1" ? "on" : "off";
    },
    enable: async function () {
      if (!API.ready()) return "off";
      var p = await Notification.requestPermission();
      if (p !== "granted") return "blocked";
      var sub = await getSub(true);
      await register(sub);
      ls.set(flag(), "1");
      return "on";
    },
    disable: async function () {
      ls.set(flag(), null);
      try { var sub = await getSub(false); if (sub) { await post("/unsubscribe", { endpoint: sub.endpoint }); await sub.unsubscribe(); } } catch (e) {}
      ls.set("bs_pushep", null);
    },
    // sign-out: stop this phone getting the old account's alerts (the choice is remembered for next sign-in)
    detach: async function () {
      try { var sub = await getSub(false); if (sub && PUSH_URL) await post("/unsubscribe", { endpoint: sub.endpoint }); } catch (e) {}
      ls.set("bs_pushep", null);
    },
    toggle: async function () { return API.state() === "on" ? (await API.disable(), "off") : API.enable(); },
    // ask the Worker to notify a friend; never blocks or shows errors
    ping: function (to, type, text) {
      try {
        if (!PUSH_URL || !uid()) return;
        if (type === "msg") { var k = to + type, now = Date.now(); if (recent[k] && now - recent[k] < 1500) return; recent[k] = now; }
        post("/notify", { to: to, type: type, text: text || "" }).catch(function () {});
      } catch (e) {}
    },
    // group notifications: the Worker looks up the members itself (type: gmsg, ginv or gadd; "to" only for gadd)
    pingGroup: function (gid, type, text, to) {
      try {
        if (!PUSH_URL || !uid()) return;
        if (type === "gmsg") { var k = gid + type, now = Date.now(); if (recent[k] && now - recent[k] < 1500) return; recent[k] = now; }
        post("/notify", { gid: gid, type: type, text: text || "", to: to || "" }).catch(function () {});
      } catch (e) {}
    },
    // new account: ask the Worker to send the welcome email (once per account, never blocks sign-up)
    welcome: function (name) { try { if (!PUSH_URL || !window.HG || !window.HG.idToken) return; post("/welcome", { name: String(name || "").slice(0, 20) }).catch(function () {}); } catch (e) {} },
    // daily reminder info (time zone, favourite game, last play). Sent only when notifications are on and something new happened.
    prefs: function (force) {
      try {
        if (!API.ready() || ls.get(flag()) !== "1" || Notification.permission !== "granted") return;
        var last = Number(ls.get("bs_lastplay") || 0), fav = ls.get("bs_favname") || "", sent = Number(ls.get("bs_prefs_t") || 0), sf = ls.get("bs_prefs_f") || "";
        if (!last) return;
        var changed = last > Number(ls.get("bs_prefs_l") || 0) || fav !== sf;
        if (!force && (!changed || Date.now() - sent < 2 * 3600 * 1000) && Date.now() - sent < 20 * 3600 * 1000) return;
        var tz = ""; try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) {}
        if (!tz) return;
        ls.set("bs_prefs_t", String(Date.now())); ls.set("bs_prefs_l", String(last)); ls.set("bs_prefs_f", fav);
        post("/prefs", { tz: tz, fav: fav, last: last }).catch(function () { ls.set("bs_prefs_t", "0"); });
      } catch (e) {}
    },
    refresh: async function () {
      try {
        if (!API.ready() || Notification.permission !== "granted" || ls.get(flag()) !== "1") return;
        var sub = await getSub(true); await register(sub); API.prefs(true);
      } catch (e) {}
    }
  };
  window.HGPush = API;
  window.addEventListener("hg-auth", function () { API.refresh(); });
  document.addEventListener("visibilitychange", function () { if (document.hidden) API.prefs(false); });
  window.addEventListener("pagehide", function () { API.prefs(false); });
})();
