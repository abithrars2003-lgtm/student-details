const loginPanel = document.querySelector("#admin-login-panel");
const loginForm = document.querySelector("#admin-login-form");
const loginError = document.querySelector("#admin-login-error");
const dashboard = document.querySelector("#admin-dashboard");
const notice = document.querySelector("#admin-notice");
const usersBody = document.querySelector("#users-body");
const activityBody = document.querySelector("#activity-body");
let allUsers = [];

const readResponse = async (response, requireAdmin = false) => {
  const contentType = response.headers.get("Content-Type") || "";
  if (!contentType.includes("application/json")) {
    throw new Error("The admin service returned an unexpected response.");
  }
  const result = await response.json();
  if (!response.ok) {
    if (requireAdmin && response.status === 401) {
      showAdminLogin("Your admin session expired. Please sign in again.");
    }
    throw new Error(result.error || "The request could not be completed.");
  }
  return result;
};

const showNotice = (message, state = "success") => {
  notice.textContent = message;
  notice.dataset.state = state;
  notice.hidden = false;
};

const formatDate = (value) => {
  if (!value) {
    return "Never";
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
};

const makeCell = (value, className = "") => {
  const cell = document.createElement("td");
  if (className) {
    cell.className = className;
  }
  cell.textContent = value;
  return cell;
};

const makeActionButton = (text, className, handler) => {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = text;
  button.addEventListener("click", handler);
  return button;
};

const renderUsers = () => {
  const query = document.querySelector("#user-search").value.trim().toLowerCase();
  const visibleUsers = allUsers.filter((user) =>
    [user.name, user.email, user.whatsapp].some((value) =>
      value.toLowerCase().includes(query)
    )
  );
  usersBody.replaceChildren();

  for (const user of visibleUsers) {
    const row = document.createElement("tr");
    const identity = document.createElement("td");
    identity.className = "user-identity";
    const name = document.createElement("strong");
    name.textContent = user.name;
    const email = document.createElement("span");
    email.textContent = user.email;
    identity.append(name, email);
    row.append(identity);
    row.append(makeCell(user.whatsapp));
    row.append(makeCell(formatDate(user.registered_at)));
    row.append(makeCell(String(user.successful_logins)));
    row.append(makeCell(formatDate(user.last_login_at)));

    const statusCell = document.createElement("td");
    const statusPill = document.createElement("span");
    statusPill.className = user.is_banned ? "status-pill banned" : "status-pill active";
    statusPill.textContent = user.is_banned ? "Banned" : "Active";
    statusCell.append(statusPill);
    row.append(statusCell);

    const actions = document.createElement("td");
    actions.className = "row-actions";
    actions.append(makeActionButton(
      user.is_banned ? "Unban" : "Ban",
      user.is_banned ? "action-button" : "action-button action-warning",
      () => changeBanStatus(user)
    ));
    actions.append(makeActionButton(
      "Delete",
      "action-button action-danger",
      () => deleteUser(user)
    ));
    row.append(actions);
    usersBody.append(row);
  }
  document.querySelector("#users-empty").hidden = visibleUsers.length > 0;
};

const renderActivity = (activity) => {
  activityBody.replaceChildren();
  for (const entry of activity) {
    const row = document.createElement("tr");
    const identity = document.createElement("td");
    identity.className = "user-identity";
    const name = document.createElement("strong");
    name.textContent = entry.name || "Unregistered email";
    const email = document.createElement("span");
    email.textContent = entry.email;
    identity.append(name, email);
    row.append(identity);
    row.append(makeCell(formatDate(entry.attempted_at)));

    const outcomeCell = document.createElement("td");
    const outcome = document.createElement("span");
    outcome.className = `activity-result ${entry.outcome}`;
    outcome.textContent = entry.outcome === "success"
      ? "Successful"
      : entry.outcome === "banned"
        ? "Blocked — banned"
        : "Failed";
    outcomeCell.append(outcome);
    row.append(outcomeCell);
    activityBody.append(row);
  }
  document.querySelector("#activity-empty").hidden = activity.length > 0;
};

const loadUsers = async (announce = false) => {
  try {
    const result = await readResponse(
      await fetch("/api/admin/lms/users", { cache: "no-store" }),
      true
    );
    allUsers = result.users;
    document.querySelector("#user-count").textContent = String(allUsers.length);
    document.querySelector("#active-count").textContent = String(
      allUsers.filter((user) => !user.is_banned).length
    );
    document.querySelector("#banned-count").textContent = String(
      allUsers.filter((user) => user.is_banned).length
    );
    renderUsers();
    renderActivity(result.activity);
    if (announce) {
      showNotice("User list and login activity refreshed.");
    }
  } catch (error) {
    showNotice(error instanceof Error ? error.message : "Could not load user data.", "error");
  }
};

const changeBanStatus = async (user) => {
  const banned = !user.is_banned;
  const action = banned ? "ban" : "unban";
  if (!window.confirm(`Are you sure you want to ${action} ${user.name}?`)) {
    return;
  }

  try {
    const result = await readResponse(
      await fetch(`/api/admin/lms/users/${user.id}/ban`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ banned })
      }),
      true
    );
    showNotice(result.message);
    await loadUsers();
  } catch (error) {
    showNotice(error instanceof Error ? error.message : `Could not ${action} the user.`, "error");
  }
};

const deleteUser = async (user) => {
  if (!window.confirm(`Permanently delete ${user.name} (${user.email})? Login activity will remain in the audit log.`)) {
    return;
  }

  try {
    const result = await readResponse(
      await fetch(`/api/admin/lms/users/${user.id}`, { method: "DELETE" }),
      true
    );
    showNotice(result.message);
    await loadUsers();
  } catch (error) {
    showNotice(error instanceof Error ? error.message : "Could not delete the user.", "error");
  }
};

const showAdminDashboard = async (message = "") => {
  loginPanel.hidden = true;
  dashboard.hidden = false;
  loginError.textContent = "";
  if (message) {
    showNotice(message);
  }
  await loadUsers();
};

const showAdminLogin = (message = "") => {
  loginPanel.hidden = false;
  dashboard.hidden = true;
  loginError.textContent = message;
};

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submitButton = document.querySelector("#admin-login-submit");
  loginError.textContent = "";
  submitButton.disabled = true;
  submitButton.textContent = "Signing in…";

  try {
    await readResponse(await fetch("/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(Object.fromEntries(new FormData(loginForm)))
    }));
    loginForm.reset();
    await showAdminDashboard("Admin sign-in successful.");
  } catch (error) {
    const message = error instanceof Error ? error.message : "Admin sign-in failed.";
    loginError.textContent = message;
    showNotice(message, "error");
  } finally {
    submitButton.disabled = false;
    submitButton.textContent = "Sign in to admin";
  }
});

document.querySelector("#refresh-users").addEventListener("click", () => loadUsers(true));
document.querySelector("#user-search").addEventListener("input", renderUsers);

document.querySelector("#admin-logout").addEventListener("click", async () => {
  try {
    const result = await readResponse(await fetch("/api/admin/logout", { method: "POST" }));
    showAdminLogin(result.message);
    showNotice(result.message);
  } catch (error) {
    showNotice(error instanceof Error ? error.message : "Could not sign out.", "error");
  }
});

fetch("/api/admin/session", { cache: "no-store" })
  .then(readResponse)
  .then((result) => {
    if (result.authenticated) {
      return showAdminDashboard();
    }
    showAdminLogin();
  })
  .catch((error) => {
    showAdminLogin(
      error instanceof Error ? error.message : "Admin sign-in could not be checked."
    );
  });
