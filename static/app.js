(function () {
  var form = document.querySelector("form.scan");
  if (form) {
    form.addEventListener("submit", function () {
      var button = form.querySelector("button[type='submit']");
      if (!button) return;
      button.disabled = true;
      button.textContent = "Scoring…";
    });
  }

  var copy = document.querySelector("[data-copy]");
  var share = document.getElementById("share-url");
  if (!copy || !share) return;
  copy.addEventListener("click", function () {
    var text = share.value;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () { copy.textContent = "Copied"; },
        function () {
          share.focus();
          share.select();
        }
      );
      return;
    }
    share.focus();
    share.select();
  });
})();
