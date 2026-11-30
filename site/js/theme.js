// Applied before first paint: the saved theme (light by default) and the motion preference.
(function () {
  "use strict";
  var root = document.documentElement;
  var theme = "light";
  try {
    var saved = window.localStorage.getItem("blink-theme");
    if (saved === "dark" || saved === "light") theme = saved;
  } catch (e) {
    /* storage can be unavailable; light it is */
  }
  root.setAttribute("data-theme", theme);
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    root.setAttribute("data-motion", "reduce");
  }
})();
