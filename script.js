const themeToggle = document.querySelector("[data-theme-toggle]");

if (themeToggle) {
  themeToggle.addEventListener("click", () => {
    const isDark = document.documentElement.dataset.theme === "dark";
    const nextTheme = isDark ? "light" : "dark";

    document.documentElement.dataset.theme = nextTheme;
    themeToggle.setAttribute("aria-pressed", String(nextTheme === "dark"));
    themeToggle.setAttribute(
      "aria-label",
      `Switch to ${nextTheme === "dark" ? "light" : "dark"} theme`
    );
    themeToggle.textContent = `${nextTheme === "dark" ? "Light" : "Dark"} theme`;
  });
}
