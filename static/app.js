// Confirmation prompts without inline handlers (keeps the Content-Security-Policy strict).
document.addEventListener('submit', function (e) {
  var msg = e.target.dataset && e.target.dataset.confirm;
  if (msg && !window.confirm(msg)) e.preventDefault();
});
