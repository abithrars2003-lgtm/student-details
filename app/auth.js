const registerForm = document.querySelector("#register-form");
const loginForm = document.querySelector("#login-form");

const readResponse = async (response) => {
  const contentType = response.headers.get("Content-Type") || "";
  if (!contentType.includes("application/json")) {
    throw new Error("The LMS service returned an unexpected response. Please try again.");
  }
  const result = await response.json();
  if (!response.ok) {
    throw new Error(result.error || "The request could not be completed.");
  }
  return result;
};

const showStatus = (element, message, state = "error") => {
  element.textContent = message;
  element.dataset.state = state;
};

document.querySelectorAll("[data-password-toggle]").forEach((toggle) => {
  toggle.addEventListener("click", () => {
    const input = document.getElementById(toggle.dataset.passwordToggle);
    const showing = input.type === "password";
    input.type = showing ? "text" : "password";
    toggle.textContent = showing ? "Hide" : "Show";
    toggle.setAttribute("aria-label", `${showing ? "Hide" : "Show"} password`);
  });
});

if (registerForm) {
  const status = document.querySelector("#register-status");
  const submitButton = registerForm.querySelector('button[type="submit"]');
  const registeredAt = document.querySelector("#registered-at");

  registerForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    status.textContent = "";
    delete status.dataset.state;
    submitButton.disabled = true;
    submitButton.textContent = "Creating your account…";

    try {
      const result = await readResponse(await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(new FormData(registerForm)))
      }));
      registeredAt.value = new Date(result.user.registered_at).toLocaleString();
      registerForm.querySelector("#register-password").value = "";
      showStatus(status, result.message, "success");
      submitButton.textContent = "Account created";
    } catch (error) {
      showStatus(
        status,
        error instanceof Error ? error.message : "Your account could not be created."
      );
      submitButton.disabled = false;
      submitButton.textContent = "Create account";
    }
  });
}

if (loginForm) {
  const status = document.querySelector("#login-status");
  const submitButton = loginForm.querySelector('button[type="submit"]');

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    status.textContent = "";
    delete status.dataset.state;
    submitButton.disabled = true;
    submitButton.textContent = "Signing in…";

    try {
      await readResponse(await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(new FormData(loginForm)))
      }));
      window.location.assign("/app/dashboard.html");
    } catch (error) {
      showStatus(
        status,
        error instanceof Error ? error.message : "Could not sign in."
      );
    } finally {
      submitButton.disabled = false;
      submitButton.innerHTML = 'Sign in <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14m-6-6 6 6-6 6"/></svg>';
    }
  });

  fetch("/api/auth/session")
    .then(readResponse)
    .then((result) => {
      if (result.authenticated) {
        window.location.replace("/app/dashboard.html");
      }
    })
    .catch(() => {
      showStatus(status, "Could not connect to the LMS sign-in service. Please try again.");
    });
}
