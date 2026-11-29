// Blink lab: field_read_only / correlated_read_and_beacon scenarios.
// LAB FIXTURE - inert by design: when the card number field changes it reads the field and
// discards the value at once. It stores nothing, sends nothing and derives nothing from it.
(function () {
  "use strict";
  document.addEventListener("input", function (event) {
    var field = event.target;
    if (field && field.getAttribute && field.getAttribute("autocomplete") === "cc-number") {
      var discarded = field.value;
      discarded = null;
    }
  }, true);
})();
