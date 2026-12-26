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

const contactForm = document.querySelector("#contact-form");

if (contactForm) {
  const status = document.querySelector("#contact-form-status");
  const submitButton = contactForm.querySelector('button[type="submit"]');

  contactForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    status.textContent = "Sending your message…";
    submitButton.disabled = true;

    try {
      const response = await fetch("/api/contact", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(new FormData(contactForm)))
      });
      const result = await response.json();

      if (!response.ok) {
        throw new Error(result.error || "Your message could not be sent.");
      }

      status.textContent = result.message;
      contactForm.reset();
    } catch (error) {
      status.textContent = error instanceof Error
        ? error.message
        : "Unable to connect. Please try again.";
    } finally {
      submitButton.disabled = false;
    }
  });
}

const adminPage = document.querySelector("[data-admin-page]");

if (adminPage) {
  const loginPanel = document.querySelector("#admin-login-panel");
  const loginForm = document.querySelector("#admin-login-form");
  const dashboard = document.querySelector("#admin-dashboard");
  const status = document.querySelector("#admin-status");
  const messageList = document.querySelector("#admin-message-list");
  const messageDetail = document.querySelector("#admin-message-detail");
  let selectedMessageId = null;

  const readResponse = async (response) => {
    const result = response.status === 204 ? {} : await response.json();
    if (!response.ok) {
      throw new Error(result.error || "The request could not be completed.");
    }
    return result;
  };

  const showSignedOut = (message = "") => {
    loginPanel.hidden = false;
    dashboard.hidden = true;
    messageDetail.hidden = true;
    status.textContent = message;
  };

  const showMessage = async (messageId) => {
    status.textContent = "Loading message…";
    try {
      const response = await fetch(`/api/admin/messages/${messageId}`);
      const message = await readResponse(response);
      selectedMessageId = message.id;
      document.querySelector("#detail-name").textContent = message.name;
      document.querySelector("#detail-email").textContent = message.email;
      document.querySelector("#detail-date").textContent = `${message.created_at} UTC`;
      document.querySelector("#detail-message").textContent = message.message;
      messageDetail.hidden = false;
      status.textContent = "";
    } catch (error) {
      status.textContent = error instanceof Error ? error.message : "Could not load this message.";
    }
  };

  const loadMessages = async () => {
    status.textContent = "Loading messages…";
    try {
      const response = await fetch("/api/admin/messages");
      const result = await readResponse(response);
      messageList.replaceChildren();

      if (result.messages.length === 0) {
        const emptyState = document.createElement("li");
        emptyState.className = "admin-empty-state";
        emptyState.textContent = "No contact messages yet.";
        messageList.append(emptyState);
      }

      for (const message of result.messages) {
        const item = document.createElement("li");
        item.className = "admin-message-item";

        const summary = document.createElement("div");
        summary.className = "admin-message-summary";
        const name = document.createElement("h3");
        name.textContent = message.name;
        const metadata = document.createElement("p");
        metadata.textContent = `${message.email} · ${message.created_at} UTC`;
        summary.append(name, metadata);

        const actions = document.createElement("div");
        actions.className = "admin-message-actions";
        const viewButton = document.createElement("button");
        viewButton.className = "admin-button";
        viewButton.type = "button";
        viewButton.textContent = "View";
        viewButton.setAttribute("aria-label", `View message from ${message.name}`);
        viewButton.addEventListener("click", () => showMessage(message.id));

        const deleteButton = document.createElement("button");
        deleteButton.className = "admin-button admin-button-danger";
        deleteButton.type = "button";
        deleteButton.textContent = "Delete";
        deleteButton.setAttribute("aria-label", `Delete message from ${message.name}`);
        deleteButton.addEventListener("click", async () => {
          if (!window.confirm(`Delete the message from ${message.name}?`)) {
            return;
          }

          status.textContent = "Deleting message…";
          try {
            await readResponse(await fetch(`/api/admin/messages/${message.id}`, {
              method: "DELETE"
            }));
            if (selectedMessageId === message.id) {
              selectedMessageId = null;
              messageDetail.hidden = true;
            }
            await loadMessages();
          } catch (error) {
            status.textContent = error instanceof Error ? error.message : "Could not delete this message.";
          }
        });

        actions.append(viewButton, deleteButton);
        item.append(summary, actions);
        messageList.append(item);
      }

      status.textContent = "";
    } catch (error) {
      if (error instanceof Error && error.message === "Please sign in to manage messages.") {
        showSignedOut("Your session expired. Please sign in again.");
        return;
      }
      status.textContent = error instanceof Error ? error.message : "Could not load messages.";
    }
  };

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submitButton = loginForm.querySelector('button[type="submit"]');
    status.textContent = "Signing in…";
    submitButton.disabled = true;
    try {
      await readResponse(await fetch("/api/admin/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(new FormData(loginForm)))
      }));
      loginForm.reset();
      loginPanel.hidden = true;
      dashboard.hidden = false;
      await loadMessages();
    } catch (error) {
      status.textContent = error instanceof Error ? error.message : "Could not sign in.";
    } finally {
      submitButton.disabled = false;
    }
  });

  document.querySelector("#admin-logout").addEventListener("click", async () => {
    try {
      await readResponse(await fetch("/api/admin/logout", { method: "POST" }));
      loginForm.reset();
      showSignedOut("You have signed out.");
    } catch (error) {
      status.textContent = error instanceof Error ? error.message : "Could not sign out.";
    }
  });

  fetch("/api/admin/session")
    .then(readResponse)
    .then((result) => {
      if (result.authenticated) {
        loginPanel.hidden = true;
        dashboard.hidden = false;
        return loadMessages();
      }
      status.textContent = "";
    })
    .catch(() => {
      status.textContent = "Could not connect to the admin service. Start the backend and try again.";
    });
}
