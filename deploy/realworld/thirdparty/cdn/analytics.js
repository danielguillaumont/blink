// Blink real-world validation: an approved third-party script the clean store loads on purpose.
// FIXTURE - inert: it only sets a flag. It reads nothing and sends nothing.
(function () {
  "use strict";
  window.blinkLabAnalytics = { loaded: true, version: "1.0.0" };
})();
