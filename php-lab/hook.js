/* PHP Lab beacon — mirrors app/static/lab.js, but this storefront is on a
 * different origin (php -S on :8002), so it targets the Flask lab's
 * /api/report absolute URL. Alerts on these pages are recorded as playground
 * telemetry by the main lab. */
(function () {
  "use strict";
  var root = document.documentElement;
  var api = (root && root.getAttribute("data-lab"))
    || (location.protocol + "//" + location.hostname + ":8000");
  var ch = (root && root.getAttribute("data-challenge")) || "playground";
  var level = (root && root.getAttribute("data-level")) || "low";
  var stages = (root && root.getAttribute("data-stages")) === "1";

  // Local progress for lab.php: only a real dialog proves execution here.
  // Stageable pages record per difficulty; technique pages record once.
  function markSolved() {
    if (!ch || ch.indexOf("php-") !== 0) return;
    try {
      var key = "nova-php-solved";
      var solved = JSON.parse(localStorage.getItem(key) || "{}") || {};
      solved[ch + "@" + (stages ? level : "single")] = Date.now();
      localStorage.setItem(key, JSON.stringify(solved));
    } catch (e) { /* private mode / storage disabled */ }
  }

  function beacon(token) {
    try {
      fetch(api + "/api/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challenge: ch, token: token, message: token }),
      });
    } catch (e) { /* never break the original call */ }
  }

  function hook(name) {
    var orig = window[name];
    window[name] = function (msg) {
      var s = msg === undefined ? "" : String(msg);
      markSolved();
      beacon(s);
      return orig ? orig(s) : undefined;
    };
  }
  hook("alert");
  hook("confirm");
  hook("prompt");
  window.__lab_pwn = function (token) {
    markSolved();
    beacon(token || "pwn");
  };
})();
