// Blink lab: correlated_read_and_beacon scenario.
// LAB FIXTURE - inert by design: beacons the constant {"ping":1} to the localhost lab sink.
// It never touches a form field.
(function () {
  "use strict";
  navigator.sendBeacon("${sink}/collect", '{"ping":1}');
})();
