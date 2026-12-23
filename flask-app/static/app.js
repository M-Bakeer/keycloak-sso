// Closes the account menu when clicking outside it or pressing Escape.
document.addEventListener("click", function (event) {
  document.querySelectorAll("details.user-menu[open]").forEach(function (menu) {
    if (!menu.contains(event.target)) menu.removeAttribute("open");
  });
});
document.addEventListener("keydown", function (event) {
  if (event.key === "Escape") {
    document.querySelectorAll("details.user-menu[open]").forEach(function (menu) { menu.removeAttribute("open"); });
  }
});
