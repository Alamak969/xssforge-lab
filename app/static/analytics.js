/* Nova Shop analytics beacon (internal script gadget).
 * Reads the ?cb= parameter from its OWN <script src> and evaluates it — the
 * CSP 'self' bypass primitive. Realistic equivalent: marketing/JSONP scripts
 * that eval a callback name or a URL parameter. */
(function () {
  "use strict";
  try {
    var self = document.currentScript;
    if (!self) { return; }
    var cb = new URL(self.src, location.href).searchParams.get("cb");
    if (cb) { (0, eval)(cb); }
  } catch (e) { /* analytics must never break the page */ }
})();
