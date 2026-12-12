/* Nova Shop theme toggle — external so it works under CSP (script-src 'self').
 * Persists in localStorage under the same key the PHP sub-lab pages read, so
 * the whole "web site" (Flask + php -S) switches theme together. */
(function () {
  "use strict";
  var KEY = "nova-theme";

  function label(dark) {
    var ico = document.getElementById("theme-ico");
    var lbl = document.getElementById("theme-lbl");
    if (ico) ico.textContent = dark ? "☀️" : "🌓";
    if (lbl) lbl.textContent = dark ? "Light" : "Dark";
  }

  function apply(mode) {
    var dark = mode === "dark";
    document.documentElement.classList.toggle("dark", dark);
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
    label(dark);
  }

  try { apply(localStorage.getItem(KEY) || "light"); } catch (e) {}

  function toggle() {
    var dark = document.documentElement.classList.contains("dark");
    var next = dark ? "light" : "dark";
    try { localStorage.setItem(KEY, next); } catch (e) {}
    apply(next);
  }
  window.toggleTheme = toggle;
  document.addEventListener("DOMContentLoaded", function () {
    var b = document.getElementById("theme-btn");
    if (b) { b.addEventListener("click", toggle); }
    var ub = document.getElementById("user-btn");
    var ud = document.getElementById("user-drop");
    if (ub && ud) {
      ub.addEventListener("click", function (e) {
        e.stopPropagation();
        ud.classList.toggle("open");
      });
      document.addEventListener("click", function () { ud.classList.remove("open"); });
    }
  });
})();
