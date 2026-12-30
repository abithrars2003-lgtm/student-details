const content = document.querySelector("#dashboard-content");
const status = document.querySelector("#dashboard-status");
const loginLink = document.querySelector("#dashboard-login-link");

const readResponse = async (response) => {
  const contentType = response.headers.get("Content-Type") || "";
  if (!contentType.includes("application/json")) {
    throw new Error("The LMS service could not verify your session.");
  }
  const result = await response.json();
  if (!response.ok) {
    throw new Error(result.error || "Your session could not be verified.");
  }
  return result;
};

const formatRegisteredAt = (value) => {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short"
  });
};

const setUserInitials = (name) => {
  const initials = name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part.charAt(0))
    .join("")
    .toUpperCase();
  document.querySelectorAll("[data-user-initials]").forEach((element) => {
    element.textContent = initials || "A";
  });
};

const loadDashboard = async () => {
  try {
    const result = await readResponse(
      await fetch("/api/auth/session", { cache: "no-store" })
    );
    if (!result.authenticated || !result.user) {
      window.location.replace("/app/login.html");
      return;
    }

    const { name, email, whatsapp, registered_at: registeredAt } = result.user;
    document.querySelector("#welcome-name").textContent = name.split(/\s+/)[0];
    document.querySelectorAll("[data-user-name]").forEach((element) => {
      element.textContent = name;
    });
    document.querySelectorAll("[data-user-email]").forEach((element) => {
      element.textContent = email;
    });
    document.querySelector("#summary-registered").textContent = new Date(registeredAt)
      .toLocaleDateString(undefined, { month: "short", year: "numeric" });
    document.querySelector("#summary-date").textContent = formatRegisteredAt(registeredAt);
    document.querySelector("#summary-email").textContent = email;
    document.querySelector("#profile-name").textContent = name;
    document.querySelector("#profile-email").textContent = email;
    document.querySelector("#profile-whatsapp").textContent = whatsapp;
    document.querySelector("#profile-registered").textContent = formatRegisteredAt(registeredAt);
    setUserInitials(name);

    status.hidden = true;
    content.hidden = false;
  } catch (error) {
    status.textContent = error instanceof Error
      ? error.message
      : "Could not verify your sign-in. Please try again.";
    loginLink.hidden = false;
  }
};

document.querySelectorAll("[data-logout]").forEach((button) => {
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      await readResponse(await fetch("/api/auth/logout", { method: "POST" }));
      window.location.replace("/app/login.html");
    } catch (error) {
      status.hidden = false;
      status.textContent = error instanceof Error ? error.message : "Could not sign out.";
      button.disabled = false;
    }
  });
});

loadDashboard();
