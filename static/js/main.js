// Small UI touches. The real work happens server-side in Flask.

document.addEventListener("DOMContentLoaded", function () {
  // Disable the submit button and show a working state while a request runs,
  // so long dictionary attacks give visible feedback instead of looking frozen.
  document.querySelectorAll("form.panel").forEach(function (form) {
    form.addEventListener("submit", function () {
      const btn = form.querySelector("button[type=submit]");
      if (btn) {
        btn.dataset.label = btn.textContent;
        btn.textContent = "Working...";
        btn.disabled = true;
        // Re-enable shortly in case the page does not navigate away
        setTimeout(function () {
          btn.disabled = false;
          btn.textContent = btn.dataset.label;
        }, 8000);
      }
    });
  });
});
