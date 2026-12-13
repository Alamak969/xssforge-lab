/* XSSForge Lab — detection hook.
 * Overrides window.alert (and exposes __lab_pwn) so that ANY JavaScript that
 * executes on a lab page is beamed back to /api/report. This is how the lab
 * detects successful XSS — including confirmations from the XSSForge scanner's
 * browser oracle (its canary arrives as alert('zq...')).
 */
(function () {
  "use strict";
  function challenge() {
    var el = document.documentElement;
    return (el && el.getAttribute("data-challenge")) || "playground";
  }
  window.__lab_fired = false;

  function toast(msg) {
    try {
      var t = document.getElementById("lab-toast");
      if (!t) {
        t = document.createElement("div");
        t.id = "lab-toast";
        (document.body || document.documentElement).appendChild(t);
      }
      t.textContent = "⚠ XSS executed: " + msg;
      t.classList.add("show");
      clearTimeout(t._hide);
      t._hide = setTimeout(function () { t.classList.remove("show"); }, 5000);
    } catch (e) { /* never let the demo hook break the page */ }
  }

  function beacon(token, message) {
    try {
      fetch("/api/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: challenge(),
          token: token,
          message: message,
          fragment: location.hash || "",
        }),
      });
    } catch (e) {
      /* alert must still fire even if the beacon fails */
    }
  }

  var origAlert = window.alert;
  window.alert = function (msg) {
    window.__lab_fired = true;
    var token = msg === undefined ? "" : String(msg);
    toast(token);
    beacon(token, token);
    return origAlert.apply(window, arguments);
  };

  // Explicit goal helper for challenges that prefer confirm()/prompt() vectors.
  window.__lab_pwn = function (ch, token) {
    window.__lab_fired = true;
    toast(token || "pwn");
    beacon(token || "pwn", (token || "pwn") + " @ " + (ch || challenge()));
  };

  // Catch payloads that route through confirm()/prompt() instead of alert().
  var origConfirm = window.confirm;
  window.confirm = function (msg) {
    window.__lab_fired = true;
    toast(String(msg || ""));
    beacon(String(msg || ""), String(msg || ""));
    return origConfirm.apply(window, arguments);
  };

  var origPrompt = window.prompt;
  window.prompt = function (msg, def) {
    window.__lab_fired = true;
    toast(String(msg || ""));
    beacon(String(msg || ""), String(msg || ""));
    return origPrompt.apply(window, arguments);
  };
})();
