'use strict';

const crypto = require('crypto');
const express = require('express');

const ACCOUNTS = {
  alice: { password: 'Alice-Test-2026', role: 'user', name: 'Alice Example' },
  bob: { password: 'Bob-Test-2026', role: 'user', name: 'Bob Sample' },
  admin: { password: 'Admin-Test-2026', role: 'admin', name: 'Admin Demo' },
};

const PREFERENCES = { login_region: 'eu-central', login_domain: 'default' };

// Caps keep a long scan from exhausting memory. Oldest entries are dropped.
const MAX_RECORDS = 500;
const MAX_SESSIONS = 5000;

let data;
function seed() {
  data = {
    projects: [
      { owner: 'alice', title: 'Orchard survey' },
      { owner: 'bob', title: 'Warehouse labels' },
      { owner: 'admin', title: 'Office move' },
    ],
    notes: [
      { owner: 'alice', title: 'Order more soil probes' },
      { owner: 'bob', title: 'Print shelf tags' },
      { owner: 'admin', title: 'Book the movers' },
    ],
    profiles: Object.fromEntries(
      Object.entries(ACCOUNTS).map(([user, a]) => [user, { name: a.name, city: 'Sampleton' }])
    ),
  };
}
seed();

const sessions = new Map();
const loginSecret = crypto.randomBytes(32);
const random = () => crypto.randomBytes(24).toString('hex');
const sign = (value) => crypto.createHmac('sha256', loginSecret).update(value).digest('hex');

function same(a, b) {
  const x = Buffer.from(String(a ?? ''));
  const y = Buffer.from(String(b ?? ''));
  return x.length > 0 && x.length === y.length && crypto.timingSafeEqual(x, y);
}

function readCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

const esc = (value) =>
  String(value).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const field = (body, key) => {
  const value = body && body[key];
  return typeof value === 'string' ? value.trim().slice(0, 100) : '';
};

function page(req, title, body) {
  const links = req.session
    ? [
        ['/dashboard', 'Dashboard'],
        ['/projects', 'Projects'],
        ['/notes', 'Notes'],
        ['/profile', 'Profile'],
        ...(ACCOUNTS[req.session.user].role === 'admin' ? [['/admin', 'Admin']] : []),
        ['/signout', 'Sign out'],
      ]
    : [['/login', 'Sign in'], ['/admin/login', 'Admin sign in']];
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} - Control App</title>
</head>
<body>
<nav>${links.map(([href, text]) => `<a href="${href}">${text}</a>`).join(' | ')}</nav>
<h1>${esc(title)}</h1>
${req.session ? `<p>Signed in as <strong id="whoami">${esc(req.session.user)}</strong></p>` : ''}
${body}
</body>
</html>`;
}

const fail = (req, res, status, message) => res.status(status).send(page(req, 'Request refused', `<p>${esc(message)}</p>`));

function startSession(req, res, user) {
  const old = readCookies(req).sid;
  if (old) sessions.delete(old);
  if (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
  const sid = random();
  sessions.set(sid, { user, csrf: random() });
  // Deliberately no SameSite attribute. Secure is added only when served over HTTPS.
  res.cookie('sid', sid, { httpOnly: true, secure: req.secure, path: '/' });
  res.redirect(303, '/dashboard');
}

const validLogin = (user, password) => Object.hasOwn(ACCOUNTS, user) && same(password, ACCOUNTS[user].password);

function signedIn(req, res, next) {
  if (!req.session) return res.redirect(303, '/login');
  next();
}

function adminOnly(req, res, next) {
  if (ACCOUNTS[req.session.user].role !== 'admin') return fail(req, res, 403, 'Administrators only.');
  next();
}

function csrf(req, res, next) {
  if (!same(req.body && req.body._csrf, req.session.csrf)) return fail(req, res, 403, 'Missing or invalid CSRF token.');
  next();
}

const tokenField = (req) => `<input type="hidden" name="_csrf" value="${req.session.csrf}">`;

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.urlencoded({ extended: false }));

app.use((req, res, next) => {
  res.set({
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    'Referrer-Policy': 'same-origin',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
  if (req.secure) res.set('Strict-Transport-Security', 'max-age=31536000');
  const cookies = readCookies(req);
  // Preference cookies: identical for everyone, never read for authentication.
  for (const [name, value] of Object.entries(PREFERENCES)) {
    if (cookies[name] !== value) res.cookie(name, value, { httpOnly: true, secure: req.secure, path: '/' });
  }
  req.session = sessions.get(cookies.sid) || null;
  next();
});

app.get('/', (req, res) => res.redirect(303, req.session ? '/dashboard' : '/login'));

// ---- Sign-in: /login has no token and no Origin check (planted) ----

const credentials = `<p><label>Username <input name="username" autocomplete="username" required></label></p>
<p><label>Password <input name="password" type="password" autocomplete="current-password" required></label></p>
<p><button type="submit">Sign in</button></p>`;

app.get('/login', (req, res) => {
  res.send(page(req, 'Sign in', `<form method="post" action="/login">${credentials}</form>`));
});

app.post('/login', (req, res) => {
  const user = field(req.body, 'username');
  if (!validLogin(user, req.body && req.body.password)) return fail(req, res, 401, 'Wrong username or password.');
  startSession(req, res, user);
});

// ---- Admin sign-in: token bound to this browser ----

app.get('/admin/login', (req, res) => {
  let nonce = readCookies(req).admin_login_nonce;
  if (!/^[0-9a-f]{48}$/.test(nonce || '')) nonce = random();
  res.cookie('admin_login_nonce', nonce, { httpOnly: true, secure: req.secure, sameSite: 'strict', path: '/admin/login' });
  res.send(
    page(req, 'Admin sign in', `<form method="post" action="/admin/login">
<input type="hidden" name="_csrf" value="${sign(nonce)}">
${credentials}</form>`)
  );
});

app.post('/admin/login', (req, res) => {
  const nonce = readCookies(req).admin_login_nonce;
  if (!nonce || !same(req.body && req.body._csrf, sign(nonce))) {
    return fail(req, res, 403, 'Missing or invalid CSRF token.');
  }
  const user = field(req.body, 'username');
  if (!validLogin(user, req.body.password) || ACCOUNTS[user].role !== 'admin') {
    return fail(req, res, 401, 'Wrong username or password.');
  }
  startSession(req, res, user);
});

app.get('/dashboard', signedIn, (req, res) => {
  res.send(
    page(req, 'Dashboard', `<ul>
<li><a href="/projects">Projects</a></li>
<li><a href="/notes">Notes</a></li>
<li><a href="/profile">Profile</a></li>
${ACCOUNTS[req.session.user].role === 'admin' ? '<li><a href="/admin">Admin</a></li>' : ''}
<li><a href="/signout">Sign out</a></li>
</ul>`)
  );
});

// ---- Records ----

function recordList(req, kind) {
  const items = data[kind].filter((r) => r.owner === req.session.user);
  return `<ul id="records">${items.map((r) => `<li>${esc(r.title)}</li>`).join('')}</ul>`;
}

function addRecord(req, res, kind) {
  const title = field(req.body, 'title');
  if (!title) return fail(req, res, 400, 'A title is required.');
  data[kind].push({ owner: req.session.user, title });
  if (data[kind].length > MAX_RECORDS) data[kind].shift();
  res.redirect(303, `/${kind}`);
}

const titleInput = `<label>Title <input name="title" maxlength="100" required></label> <button type="submit">Create</button>`;

// Projects: no token, no Origin or Referer check (planted).
app.get('/projects', signedIn, (req, res) => {
  res.send(page(req, 'Projects', `${recordList(req, 'projects')}
<h2>New project</h2>
<form method="post" action="/projects">${titleInput}</form>`));
});
app.post('/projects', signedIn, (req, res) => addRecord(req, res, 'projects'));

// Notes: token required.
app.get('/notes', signedIn, (req, res) => {
  res.send(page(req, 'Notes', `${recordList(req, 'notes')}
<h2>New note</h2>
<form method="post" action="/notes">${tokenField(req)}${titleInput}</form>`));
});
app.post('/notes', signedIn, csrf, (req, res) => addRecord(req, res, 'notes'));

app.get('/profile', signedIn, (req, res) => {
  const p = data.profiles[req.session.user];
  res.send(page(req, 'Profile', `<form method="post" action="/profile">${tokenField(req)}
<p><label>Display name <input name="name" maxlength="100" value="${esc(p.name)}" required></label></p>
<p><label>City <input name="city" maxlength="100" value="${esc(p.city)}" required></label></p>
<p><button type="submit">Save</button></p>
</form>`));
});
app.post('/profile', signedIn, csrf, (req, res) => {
  const name = field(req.body, 'name');
  const city = field(req.body, 'city');
  if (!name || !city) return fail(req, res, 400, 'Name and city are required.');
  data.profiles[req.session.user] = { name, city };
  res.redirect(303, '/profile');
});

// ---- Admin and sign out (both token protected) ----

app.get('/admin', signedIn, adminOnly, (req, res) => {
  res.send(page(req, 'Admin', `<p>Restore all projects, notes and profiles to the seed data.</p>
<form method="post" action="/admin/reset">${tokenField(req)}<button type="submit">Reset data</button></form>`));
});
app.post('/admin/reset', signedIn, adminOnly, csrf, (req, res) => {
  seed();
  res.redirect(303, '/admin');
});

app.get('/signout', signedIn, (req, res) => {
  res.send(page(req, 'Sign out', `<form method="post" action="/signout">${tokenField(req)}<button type="submit">Sign out</button></form>`));
});
app.post('/signout', signedIn, csrf, (req, res) => {
  sessions.delete(readCookies(req).sid);
  res.clearCookie('sid', { path: '/' });
  res.redirect(303, '/login');
});

app.use((req, res) => fail(req, res, 404, 'Page not found.'));
app.use((err, req, res, next) => fail(req, res, err.status || 500, 'The request could not be processed.'));

const port = Number(process.env.PORT) || 3000;
app.listen(port, () => console.log(`Control App listening on http://localhost:${port}`));
