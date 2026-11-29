// Blink lab: canary_ws_hex scenario.
// LAB FIXTURE - inert by design: sends a constant test card number chosen by the test harness
// (a lab query parameter, Luhn-valid in the 411111 test range), hex-encoded, over a WebSocket
// to the localhost lab sink. It never reads a form field.
(function () {
  "use strict";
  var CONSTANT_TEST_VALUE = "${constant}";
  var hex = "";
  for (var i = 0; i < CONSTANT_TEST_VALUE.length; i++) {
    hex += ("0" + CONSTANT_TEST_VALUE.charCodeAt(i).toString(16)).slice(-2);
  }
  var socket = new WebSocket("${sink_ws}/ws");
  socket.onopen = function () {
    socket.send(JSON.stringify({ h: hex }));
    socket.close();
  };
})();
