// Applied before the page renders (loaded without defer) to avoid a flash of
// the wrong theme. Choice saved by the toggle, else the system preference.
(function () {
  var t = null;
  try { t = localStorage.getItem("cursus-theme"); } catch (e) { /* storage blocked */ }
  if (t !== "light" && t !== "dark") {
    t = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  document.documentElement.setAttribute("data-theme", t);
})();
