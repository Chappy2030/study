/* One sign-in for every chappy.fish app.
   Supabase keeps its session in cookies on .chappy.fish instead of per-site localStorage,
   so signing in on one app signs you in on all of them. Same file is copied into each app.
   Off chappy.fish (local testing) it falls back to normal localStorage.
   Every write also goes to this site's localStorage, and reads fall back to it, so a browser that
   doesn't keep the shared cookies (seen on Opera GX) still stays signed in on reload. */
(function () {
  'use strict';
  var shared = /(^|\.)chappy\.fish$/.test(location.hostname);
  var P = 'cs_', CH = 1200, OPTS = '; Domain=.chappy.fish; Path=/; Secure; SameSite=Lax';
  var L = window.localStorage;

  function jar() {
    var o = {}, a = document.cookie ? document.cookie.split('; ') : [];
    for (var i = 0; i < a.length; i++) { var j = a[i].indexOf('='); if (j > 0) o[a[i].slice(0, j)] = a[i].slice(j + 1); }
    return o;
  }
  function put(name, val) { document.cookie = name + '=' + val + OPTS + '; Max-Age=31536000'; }
  function del(name) { document.cookie = name + '=' + OPTS + '; Max-Age=0'; }
  function lget(k) { try { return L.getItem(P + k); } catch (e) { return null; } }
  function lset(k, v) { try { L.setItem(P + k, v); } catch (e) {} }
  function ldel(k) { try { L.removeItem(P + k); } catch (e) {} }

  function cget(k) {
    var c = jar(), s = '', i = 0, n = P + k + '.';
    if (!(n + '0' in c)) return null;
    while (n + i in c) s += decodeURIComponent(c[n + i++]);
    return s;
  }

  window.chappySSO = shared ? {
    getItem: function (k) {
      var v = cget(k);
      if (v !== null) { if (lget(k) !== v) lset(k, v); return v; } // the shared copy wins: another app may have refreshed it
      return lget(k);
    },
    setItem: function (k, v) {
      var n = P + k + '.', c = jar(), i = 0;
      for (; i * CH < v.length; i++) put(n + i, encodeURIComponent(v.slice(i * CH, (i + 1) * CH)));
      for (; n + i in c; i++) del(n + i);
      lset(k, v);
    },
    removeItem: function (k) {
      var n = P + k + '.', c = jar();
      for (var i = 0; n + i in c; i++) del(n + i);
      ldel(k);
    }
  } : window.localStorage;
})();
