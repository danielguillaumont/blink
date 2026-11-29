// Blink lab: the trust badge after its CDN domain "changed owner" (cdn_domain_changed_owner).
// LAB FIXTURE - inert: it only writes a different static label.
(function () {
  "use strict";
  var badge = document.getElementById("trust-badge");
  if (badge) {
    badge.textContent = "Protected by LabTrust (new owner demo)";
  }
})();
