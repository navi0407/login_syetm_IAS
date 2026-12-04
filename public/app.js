const MIN_PASSWORD_LENGTH = 12;
let csrfToken = "";

const authCard = document.getElementById("authCard");
const dashboardSection = document.getElementById("dash");
const topNav = document.getElementById("topnav");
const navAuditLog = document.getElementById("navLogs");

const tabLogin = document.getElementById("tabLogin");
const tabRegister = document.getElementById("tabRegister");
const loginForm = document.getElementById("loginForm");
const registerForm = document.getElementById("registerForm");

const loginUsername = document.getElementById("lUser");
const loginPassword = document.getElementById("lPass");
const registerUsername = document.getElementById("rUser");
const registerEmail = document.getElementById("rEmail");
const registerPassword = document.getElementById("rPass");
const registerConsent = document.getElementById("rConsent");

const message = document.getElementById("msg");
const welcomeName = document.getElementById("who");
const roleBadge = document.getElementById("roleBadge");
const auditLogSection = document.getElementById("logs");
const auditLogBody = document.getElementById("logBody");
const logoutButton = document.getElementById("logoutBtn");

const showPasswordBoxes = document.getElementsByClassName("show-password-box");

async function sendRequest(path, method, body) {
    const options = {
        method: method,
        headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken
        }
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

    return {
        ok: response.ok,
        data: data
    };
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
    const ruleNames = {
        length: "len",
        upper: "up",
        lower: "low",
        number: "num"
    };

    const item = document.querySelector(
        '#rules [data-r="' + ruleNames[ruleName] + '"]'
    );

    if (item) {
        if (isMet) {
            item.classList.add("met");
        } else {
            item.classList.remove("met");
        }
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

    if (passwordInput) {
        if (box.checked) {
            passwordInput.type = "text";
        } else {
            passwordInput.type = "password";
        }
    }
}

async function handleLogin(event) {
    event.preventDefault();

    const result = await sendRequest("/login", "POST", {
        username: loginUsername.value.trim(),
        password: loginPassword.value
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
        consent: registerConsent.checked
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