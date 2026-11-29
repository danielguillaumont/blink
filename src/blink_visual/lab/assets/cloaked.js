// Lab fixture (cloaked_by_user_agent). Inert: it only marks the page. The lab serves it
// only to mobile user agents, so it shows up only as a cross-profile divergence.
(function () {
  "use strict";
  document.documentElement.setAttribute("data-lab-promo", "mobile");
})();
