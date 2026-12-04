let csrf = "";
const $ = (id) => document.getElementById(id);

async function api(path, method = "GET", body) {
  const r = await fetch("/api" + path, {
    method,
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, data };
}

function msg(text, ok) {
  const m = $("msg");
  m.textContent = text;
  m.className = "alert " + (ok ? "ok" : "err");
}

function show(view) {
  const dash = view === "dash";
  $("loginForm").hidden = view !== "loginForm";
  $("registerForm").hidden = view !== "registerForm";
  $("authCard").hidden = dash;
  $("dash").hidden = !dash;
  $("topnav").hidden = !dash;
  $("tabLogin").classList.toggle("on", view === "loginForm");
  $("tabRegister").classList.toggle("on", view === "registerForm");
  msg("", true);
}

function showDash(u) {
  show("dash");
  const admin = u.role === "admin";
  $("who").textContent = u.username;
  $("roleBadge").textContent = u.role;
  $("logs").hidden = !admin;
  $("navLogs").hidden = !admin;
  if (admin) loadLogs();
}

async function loadLogs() {
  const r = await api("/admin/logs");
  const body = $("logBody");
  body.replaceChildren();
  (r.data || []).forEach((l) => {
    const tr = document.createElement("tr");
    [l.created_at, l.username_tried, l.event, l.ip].forEach((v) => {
      const td = document.createElement("td");
      td.textContent = v == null ? "" : v;
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
}

$("rPass").addEventListener("input", (e) => {
  const p = e.target.value;
  const ok = {
    len: p.length >= 12,
    up: /[A-Z]/.test(p),
    low: /[a-z]/.test(p),
    num: /\d/.test(p),
  };
  document
    .querySelectorAll("#rules li")
    .forEach((li) => li.classList.toggle("met", ok[li.dataset.r]));
});

$("tabLogin").addEventListener("click", () => show("loginForm"));
$("tabRegister").addEventListener("click", () => show("registerForm"));

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("/login", "POST", {
    username: $("lUser").value.trim(),
    password: $("lPass").value,
  });
  $("lPass").value = "";
  if (!r.ok) return msg(r.data.error || "Login failed.", false);
  csrf = r.data.csrf;
  const me = await api("/me");
  if (me.ok) showDash(me.data);
});

$("registerForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("/register", "POST", {
    username: $("rUser").value.trim(),
    email: $("rEmail").value.trim(),
    password: $("rPass").value,
    consent: $("rConsent").checked,
  });
  if (!r.ok) return msg(r.data.error || "Registration failed.", false);
  $("registerForm").reset();
  document
    .querySelectorAll("#rules li")
    .forEach((li) => li.classList.remove("met"));
  show("loginForm");
  msg(r.data.message, true);
});

$("logoutBtn").addEventListener("click", async () => {
  await api("/logout", "POST");
  csrf = (await api("/csrf")).data.token;
  show("loginForm");
  msg("You have been logged out.", true);
});

(async () => {
  csrf = (await api("/csrf")).data.token;
  const me = await api("/me");
  me.ok ? showDash(me.data) : show("loginForm");
})();

// =====================================================================
//  app.js  -  the browser side of the login system
//  Sections: 1 Settings | 2 Page elements | 3 Talking to the server
//            4 Screens | 5 Password helpers | 6 Button handlers | 7 Start
// =====================================================================

// ---------- 1. SETTINGS ----------
const MIN_PASSWORD_LENGTH = 12; // must match MIN_PASSWORD_LENGTH in app.py
let csrfToken = "";

// ---------- 2. PAGE ELEMENTS (each one found once, by its id) ----------
const authCard = document.getElementById("authCard");
const dashboardSection = document.getElementById("dashboardSection");
const topNav = document.getElementById("topNav");
const navAuditLog = document.getElementById("navAuditLog");

const tabLogin = document.getElementById("tabLogin");
const tabRegister = document.getElementById("tabRegister");
const loginForm = document.getElementById("loginForm");
const registerForm = document.getElementById("registerForm");

const loginUsername = document.getElementById("loginUsername");
const loginPassword = document.getElementById("loginPassword");
const registerUsername = document.getElementById("registerUsername");
const registerEmail = document.getElementById("registerEmail");
const registerPassword = document.getElementById("registerPassword");
const registerConsent = document.getElementById("registerConsent");

const message = document.getElementById("message");
const welcomeName = document.getElementById("welcomeName");
const roleBadge = document.getElementById("roleBadge");
const auditLogSection = document.getElementById("auditLogSection");
const auditLogBody = document.getElementById("auditLogBody");
const logoutButton = document.getElementById("logoutButton");
const showPasswordBoxes = document.getElementsByClassName("show-password-box");

async function sendRequest(path, method, body) {
  const options = {
    method: method,
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
  };
  if (body) {
    options.body = JSON.stringify(body);
  }

  const response = await fetch("/api" + path, options);

  let data = {};
  try {
    data = await response.json();
  } catch (error) {
    data = {};
  }
  return { ok: response.ok, data: data };
}

function getErrorText(result) {
  if (result.data.error) {
    return result.data.error;
  }
  return "Something went wrong. Please try again.";
}

function showMessage(text, isSuccess) {
  message.textContent = text;
  if (isSuccess) {
    message.className = "alert ok";
  } else {
    message.className = "alert err";
  }
}

function hidePasswords() {
  for (const box of showPasswordBoxes) {
    box.checked = false;
  }
  loginPassword.type = "password";
  registerPassword.type = "password";
}

function showLoginScreen() {
  authCard.hidden = false;
  dashboardSection.hidden = true;
  topNav.hidden = true;
  loginForm.hidden = false;
  registerForm.hidden = true;
  tabLogin.classList.add("on");
  tabRegister.classList.remove("on");
  hidePasswords();
  showMessage("", true);
}

function showRegisterScreen() {
  authCard.hidden = false;
  dashboardSection.hidden = true;
  topNav.hidden = true;
  loginForm.hidden = true;
  registerForm.hidden = false;
  tabLogin.classList.remove("on");
  tabRegister.classList.add("on");
  hidePasswords();
  showMessage("", true);
}

function showDashboardScreen(user) {
  authCard.hidden = true;
  dashboardSection.hidden = false;
  topNav.hidden = false;
  hidePasswords();

  welcomeName.textContent = user.username;
  roleBadge.textContent = user.role;

  if (user.role === "admin") {
    auditLogSection.hidden = false;
    navAuditLog.hidden = false;
    loadAuditLog();
  } else {
    auditLogSection.hidden = true;
    navAuditLog.hidden = true;
  }
}

function addCell(row, text) {
  const cell = document.createElement("td");
  cell.textContent = text;
  row.appendChild(cell);
}

async function loadAuditLog() {
  const result = await sendRequest("/admin/logs", "GET");
  auditLogBody.innerHTML = "";

  if (!result.ok) {
    return;
  }
  for (const log of result.data) {
    const row = document.createElement("tr");
    addCell(row, log.created_at);
    addCell(row, log.username_tried);
    addCell(row, log.event);
    addCell(row, log.ip);
    auditLogBody.appendChild(row);
  }
}

function setRuleMet(ruleName, isMet) {
  const item = document.querySelector(
    '#passwordRules [data-rule="' + ruleName + '"]',
  );
  if (isMet) {
    item.classList.add("met");
  } else {
    item.classList.remove("met");
  }
}

function updatePasswordChecklist() {
  const password = registerPassword.value;
  setRuleMet("length", password.length >= MIN_PASSWORD_LENGTH);
  setRuleMet("upper", /[A-Z]/.test(password));
  setRuleMet("lower", /[a-z]/.test(password));
  setRuleMet("number", /[0-9]/.test(password));
}

function toggleShowPassword(event) {
  const box = event.target;
  const passwordInput = document.getElementById(box.dataset.target);
  if (box.checked) {
    passwordInput.type = "text";
  } else {
    passwordInput.type = "password";
  }
}

async function handleLogin(event) {
  event.preventDefault(); 

  const result = await sendRequest("/login", "POST", {
    username: loginUsername.value.trim(),
    password: loginPassword.value,
  });
  loginPassword.value = "";

  if (!result.ok) {
    showMessage(getErrorText(result), false);
    return;
  }

  csrfToken = result.data.csrf;
  const me = await sendRequest("/me", "GET");
  if (me.ok) {
    showDashboardScreen(me.data);
  }
}

async function handleRegister(event) {
  event.preventDefault();

  const result = await sendRequest("/register", "POST", {
    username: registerUsername.value.trim(),
    email: registerEmail.value.trim(),
    password: registerPassword.value,
    consent: registerConsent.checked,
  });

  if (!result.ok) {
    showMessage(getErrorText(result), false);
    return;
  }

  registerForm.reset();
  updatePasswordChecklist();
  showLoginScreen();
  showMessage(result.data.message, true);
}

async function handleLogout() {
  await sendRequest("/logout", "POST");
  const tokenResult = await sendRequest("/csrf", "GET");
  csrfToken = tokenResult.data.token;
  showLoginScreen();
  showMessage("You have been logged out.", true);
}

tabLogin.addEventListener("click", showLoginScreen);
tabRegister.addEventListener("click", showRegisterScreen);
loginForm.addEventListener("submit", handleLogin);
registerForm.addEventListener("submit", handleRegister);
logoutButton.addEventListener("click", handleLogout);
registerPassword.addEventListener("input", updatePasswordChecklist);
for (const box of showPasswordBoxes) {
  box.addEventListener("change", toggleShowPassword);
}

async function startPage() {
  const tokenResult = await sendRequest("/csrf", "GET");
  csrfToken = tokenResult.data.token;

  const me = await sendRequest("/me", "GET");
  if (me.ok) {
    showDashboardScreen(me.data);
  } else {
    showLoginScreen();
  }
}

startPage();

