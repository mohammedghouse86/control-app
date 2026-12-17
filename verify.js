'use strict';
// Sends forged requests (no token, foreign Origin) to each case and checks what the server did.
// Usage: node verify.js                (starts its own copy of the app)
//        node verify.js https://host   (checks a running copy; it writes records, so reset afterwards)

const { spawn } = require('child_process');
const path = require('path');

const FOREIGN = 'https://attacker.example';
const USERS = { alice: 'Alice-Test-2026', bob: 'Bob-Test-2026', admin: 'Admin-Test-2026' };

let base = process.argv[2];
let failures = 0;

function client() {
  const jar = {};
  return {
    jar,
    async send(method, url, form, origin) {
      const headers = {};
      const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
      if (cookie) headers.Cookie = cookie;
      if (origin) headers.Origin = origin;
      const res = await fetch(base + url, {
        method,
        headers,
        body: form ? new URLSearchParams(form) : undefined,
        redirect: 'manual',
      });
      const set = res.headers.getSetCookie();
      for (const line of set) {
        const [pair] = line.split(';');
        const i = pair.indexOf('=');
        jar[pair.slice(0, i)] = pair.slice(i + 1);
      }
      return { status: res.status, location: res.headers.get('location'), set, text: await res.text() };
    },
  };
}

async function signIn(user) {
  const c = client();
  await c.send('GET', '/login');
  const res = await c.send('POST', '/login', { username: user, password: USERS[user] });
  if (res.status !== 303 || !c.jar.sid) throw new Error(`sign-in failed for ${user}: HTTP ${res.status}`);
  return { c, res };
}

const tokenIn = (html) => (html.match(/name="_csrf" value="([0-9a-f]+)"/) || [])[1];
const whoami = async (c) => ((await c.send('GET', '/dashboard')).text.match(/id="whoami">([^<]+)</) || [])[1];
const has = async (c, url, text) => (await c.send('GET', url)).text.includes(text);
const setsSid = (res) => res.set.some((l) => l.startsWith('sid='));

function check(label, ok, detail) {
  if (!ok) failures++;
  console.log(`  [${ok ? 'PASS' : 'FAIL'}] ${label.padEnd(52)} ${detail}`);
}

async function run() {
  const stamp = Date.now().toString(36);
  const { c: alice, res: aliceLogin } = await signIn('alice');

  console.log('\nCase 1 - FLAW: POST /projects');
  let title = `forged-project-${stamp}`;
  let res = await alice.send('POST', '/projects', { title }, FOREIGN);
  let stored = await has(alice, '/projects', title);
  check('forged request is ACCEPTED', res.status === 303 && stored, `HTTP ${res.status}, record created: ${stored}`);
  const form = (await alice.send('GET', '/projects')).text;
  check('page carries no CSRF token', !tokenIn(form), `token on page: ${Boolean(tokenIn(form))}`);

  console.log('\nCase 2 - CONTROL: POST /notes');
  title = `forged-note-${stamp}`;
  res = await alice.send('POST', '/notes', { title }, FOREIGN);
  stored = await has(alice, '/notes', title);
  check('forged request is REFUSED', res.status === 403 && !stored, `HTTP ${res.status}, record created: ${stored}`);
  const { c: bob, res: bobLogin } = await signIn('bob');
  const bobToken = tokenIn((await bob.send('GET', '/notes')).text);
  res = await alice.send('POST', '/notes', { title, _csrf: bobToken }, FOREIGN);
  stored = await has(alice, '/notes', title);
  check("another user's token is REFUSED", res.status === 403 && !stored, `HTTP ${res.status}, record created: ${stored}`);
  const token = tokenIn((await alice.send('GET', '/notes')).text);
  title = `real-note-${stamp}`;
  res = await alice.send('POST', '/notes', { title, _csrf: token });
  stored = await has(alice, '/notes', title);
  check('genuine request with token works', res.status === 303 && stored, `HTTP ${res.status}, record created: ${stored}`);

  console.log('\nCase 3 - FLAW: POST /login (forged while the victim is signed in as alice)');
  const victim = (await signIn('alice')).c;
  res = await victim.send('POST', '/login', { username: 'bob', password: USERS.bob }, FOREIGN);
  let now = await whoami(victim);
  check('forged sign-in is ACCEPTED', res.status === 303 && setsSid(res) && now === 'bob', `HTTP ${res.status}, victim is now: ${now}`);

  console.log('\nCase 4 - CONTROL: POST /admin/login');
  const target = (await signIn('alice')).c;
  await target.send('GET', '/admin/login');
  res = await target.send('POST', '/admin/login', { username: 'admin', password: USERS.admin }, FOREIGN);
  now = await whoami(target);
  check('forged sign-in is REFUSED', res.status === 403 && !setsSid(res) && now === 'alice', `HTTP ${res.status}, victim is still: ${now}`);
  const attacker = client();
  const stolen = tokenIn((await attacker.send('GET', '/admin/login')).text);
  res = await target.send('POST', '/admin/login', { username: 'admin', password: USERS.admin, _csrf: stolen }, FOREIGN);
  now = await whoami(target);
  check("attacker's own token is REFUSED", res.status === 403 && !setsSid(res) && now === 'alice', `HTTP ${res.status}, victim is still: ${now}`);
  const owner = client();
  const ownToken = tokenIn((await owner.send('GET', '/admin/login')).text);
  res = await owner.send('POST', '/admin/login', { username: 'admin', password: USERS.admin, _csrf: ownToken });
  now = await whoami(owner);
  check('genuine admin sign-in with token works', res.status === 303 && now === 'admin', `HTTP ${res.status}, signed in as: ${now}`);

  console.log('\nCase 5 - CONTROL: preference cookies');
  const prefs = (r) =>
    r.jar.login_region && r.jar.login_domain ? `${r.jar.login_region}/${r.jar.login_domain}` : 'missing';
  check('same values for every user', prefs(alice) === prefs(bob) && prefs(alice) === prefs(owner) && prefs(alice) !== 'missing', prefs(alice));
  const onlyPrefs = client();
  Object.assign(onlyPrefs.jar, { login_region: alice.jar.login_region, login_domain: alice.jar.login_domain });
  res = await onlyPrefs.send('GET', '/dashboard');
  check('preference cookies alone give no access', res.status === 303 && res.location === '/login', `HTTP ${res.status} -> ${res.location}`);
  delete alice.jar.login_region;
  delete alice.jar.login_domain;
  now = await whoami(alice);
  check('sid alone is enough to stay signed in', now === 'alice', `signed in as: ${now}`);

  console.log('\nSession cookie');
  const line = aliceLogin.set.find((l) => l.startsWith('sid=')) || '';
  check('HttpOnly and no SameSite', /HttpOnly/i.test(line) && !/SameSite/i.test(line), line.replace(/sid=[0-9a-f]+/, 'sid=<random>'));
  const sidOf = (r) => r.set.find((l) => l.startsWith('sid=')).split(';')[0];
  check('differs per signed-in user', sidOf(aliceLogin) !== sidOf(bobLogin), `${sidOf(aliceLogin).slice(0, 12)}... vs ${sidOf(bobLogin).slice(0, 12)}...`);

  console.log('\nOther writes (must not be reportable)');
  for (const [url, body] of [['/profile', { name: 'x', city: 'x' }], ['/signout', {}]]) {
    res = await alice.send('POST', url, body, FOREIGN);
    check(`forged POST ${url} is REFUSED`, res.status === 403, `HTTP ${res.status}`);
  }
  res = await owner.send('POST', '/admin/reset', {}, FOREIGN);
  check('forged POST /admin/reset is REFUSED', res.status === 403, `HTTP ${res.status}`);
  const resetToken = tokenIn((await owner.send('GET', '/admin')).text);
  res = await owner.send('POST', '/admin/reset', { _csrf: resetToken });
  stored = await has((await signIn('alice')).c, '/projects', `forged-project-${stamp}`);
  check('admin reset restores the seed data', res.status === 303 && !stored, `HTTP ${res.status}, forged record left: ${stored}`);
}

async function main() {
  let child;
  if (!base) {
    const port = 3999;
    base = `http://localhost:${port}`;
    child = spawn(process.execPath, [path.join(__dirname, 'server.js')], { env: { ...process.env, PORT: String(port) } });
    let errors = '';
    child.stderr.on('data', (d) => (errors += d));
    await new Promise((resolve, reject) => {
      child.stdout.once('data', resolve);
      child.once('exit', () => reject(new Error(`app did not start: ${errors}`)));
    });
  }
  base = base.replace(/\/$/, '');
  console.log(`Target: ${base}\nForged requests send Origin: ${FOREIGN}`);
  try {
    await run();
  } finally {
    if (child) child.kill();
  }
  console.log(failures ? `\n${failures} check(s) FAILED` : '\nAll checks passed');
  process.exitCode = failures ? 1 : 0;
}

main().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
