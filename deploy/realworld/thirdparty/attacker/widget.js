// Blink real-world validation: new_third_party_script scenario.
// FIXTURE - inert: an unapproved script from a new origin that only sets a flag.
// It reads nothing and sends nothing.
(function () {
  "use strict";
  window.blinkLabWidget = { loaded: true };
})();
