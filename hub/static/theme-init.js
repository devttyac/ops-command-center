/* Ops Command Center — Blocking theme initializer to prevent dark-mode white flash */
(function () {
  "use strict";
  var theme = "light";
  try {
    var saved = localStorage.getItem("occ_theme");
    if (saved === "dark" || saved === "light") {
      theme = saved;
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      theme = "dark";
    }
  } catch (_err) {
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      theme = "dark";
    }
  }
  document.documentElement.setAttribute("data-theme", theme);
})();
