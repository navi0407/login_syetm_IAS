let csrf = '';
const $ = id => document.getElementById(id);

async function api(path, method = 'GET', body) {
  const r = await fetch('/api' + path, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, data };
}

function msg(text, ok) { const m = $('msg'); m.textContent = text; m.className = ok ? 'ok' : 'err'; }

function show(view) {
  ['loginForm', 'registerForm', 'dash'].forEach(v => { $(v).hidden = v !== view; });
  $('tabs').hidden = view === 'dash';
  $('tabLogin').classList.toggle('on', view === 'loginForm');
  $('tabRegister').classList.toggle('on', view === 'registerForm');
  msg('', true);
}

function showDash(u) {
  show('dash');
  $('who').textContent = u.username + ' (' + u.role + ')';   // textContent, never innerHTML (XSS)
  $('logs').hidden = u.role !== 'admin';
  if (u.role === 'admin') loadLogs();
}

async function loadLogs() {
  const r = await api('/admin/logs');
  const body = $('logBody'); body.replaceChildren();
  (r.data || []).forEach(l => {
    const tr = document.createElement('tr');
    [l.created_at, l.username_tried, l.event, l.ip].forEach(v => {
      const td = document.createElement('td'); td.textContent = v == null ? '' : v; tr.appendChild(td);
    });
    body.appendChild(tr);
  });
}

// Client-side hints are for usability only; the server enforces every rule again.
$('rPass').addEventListener('input', e => {
  const p = e.target.value;
  const ok = { len: p.length >= 12, up: /[A-Z]/.test(p), low: /[a-z]/.test(p), num: /\d/.test(p) };
  document.querySelectorAll('#rules li').forEach(li => li.classList.toggle('met', ok[li.dataset.r]));
});

$('tabLogin').addEventListener('click', () => show('loginForm'));
$('tabRegister').addEventListener('click', () => show('registerForm'));

$('loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  const r = await api('/login', 'POST', { username: $('lUser').value.trim(), password: $('lPass').value });
  $('lPass').value = '';
  if (!r.ok) return msg(r.data.error || 'Login failed.', false);
  csrf = r.data.csrf;
  const me = await api('/me');
  if (me.ok) showDash(me.data);
});

$('registerForm').addEventListener('submit', async e => {
  e.preventDefault();
  const r = await api('/register', 'POST', {
    username: $('rUser').value.trim(), email: $('rEmail').value.trim(),
    password: $('rPass').value, consent: $('rConsent').checked
  });
  if (!r.ok) return msg(r.data.error || 'Registration failed.', false);
  $('registerForm').reset();
  show('loginForm'); msg(r.data.message, true);
});

$('logoutBtn').addEventListener('click', async () => {
  await api('/logout', 'POST');
  csrf = (await api('/csrf')).data.token;
  show('loginForm'); msg('You have been logged out.', true);
});

(async () => {
  csrf = (await api('/csrf')).data.token;
  const me = await api('/me');
  me.ok ? showDash(me.data) : show('loginForm');
})();
