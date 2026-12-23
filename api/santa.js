// Secret Santa API for Vercel. Data lives in Upstash Redis and deletes itself after 120 days.
const J = (o, status = 200, headers = {}) =>
  new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers } });
class Oops extends Error { constructor(m, s = 400) { super(m); this.status = s; } }

const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const token = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async s => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
const rnd = n => { const a = new Uint32Array(1), m = Math.floor(2 ** 32 / n) * n; do crypto.getRandomValues(a); while (a[0] >= m); return a[0] % n; };
const shuffle = a => { a = [...a]; for (let i = a.length - 1; i > 0; i--) { const j = rnd(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; };

// ---- The draw: returns m where person i buys for person m[i], or null if the rules can't be met.
function draw(n, pairs, noswap) {
  const bad = new Uint8Array(n * n), all = [...Array(n).keys()];
  for (const i of all) bad[i * n + i] = 1;
  for (const [a, b] of pairs) bad[a * n + b] = bad[b * n + a] = 1;
  for (let t = 0; t < 60; t++) {
    const m = shuffle(all);
    if (all.every(i => !bad[i * n + m[i]] && !(noswap && m[m[i]] === i))) return m;
  }
  const m = Array(n).fill(-1), used = Array(n).fill(false);
  let steps = 0, done = 0;
  const go = () => {
    if (done === n) return true;
    if (++steps > 600) return false;
    let g = -1, opts;
    for (let i = 0; i < n; i++) if (m[i] < 0) {
      const o = [];
      for (let r = 0; r < n; r++) if (!used[r] && !bad[i * n + r] && !(noswap && m[r] === i)) o.push(r);
      if (!opts || o.length < opts.length) { g = i; opts = o; }
    }
    for (const r of shuffle(opts)) {
      m[g] = r; used[r] = true; done++;
      if (go()) return true;
      m[g] = -1; used[r] = false; done--;
    }
    return false;
  };
  return go() ? m : null;
}

// ---- Matches are stored scrambled, so opening the database table doesn't spoil the surprise.
const keyFor = async id => crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', new TextEncoder().encode('santa:' + id)), 'AES-GCM', false, ['encrypt', 'decrypt']);
async function seal(key, n) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return hex(iv) + hex(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(String(n).padStart(3, '0'))));
}
async function unseal(key, s) {
  const b = Uint8Array.from(s.match(/../g), x => parseInt(x, 16));
  return Number(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, key, b.slice(12))));
}

const TTL = 120 * 86400;
async function redis(...cmd) {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const tok = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !tok) throw new Oops('Setup is not finished: connect an Upstash Redis database to this Vercel project, then redeploy.', 500);
  const r = await fetch(url, { method: 'POST', headers: { authorization: 'Bearer ' + tok }, body: JSON.stringify(cmd) });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error('Redis: ' + (j.error || r.status));
  return j.result;
}
const clean = (s, n) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);


// "ev:<id>" holds the event. "cl:<id>:<round>" holds who has opened. A redraw starts a new round.
async function createEvent(b) {
  const title = clean(b.title, 60) || 'Secret Santa', names = [], seen = new Set();
  if (!Array.isArray(b.names) || !Array.isArray(b.pairs ?? [])) throw new Oops('Please add the names again.');
  for (const x of b.names.slice(0, 200)) {
    const n = clean(x, 40), k = n.toLowerCase();
    if (!n) continue;
    if (seen.has(k)) throw new Oops('"' + n + '" is there twice. Add an initial so people can tell them apart.');
    seen.add(k); names.push(n);
  }
  if (names.length < 3) throw new Oops('Add at least 3 people.');
  if (names.length > 60) throw new Oops('One event can have up to 60 people.');
  const pairs = (b.pairs ?? []).slice(0, 200).map(p => [names.indexOf(clean(p?.[0], 40)), names.indexOf(clean(p?.[1], 40))]).filter(([x, y]) => x >= 0 && y >= 0 && x !== y);
  const m = draw(names.length, pairs, !!b.noswap);
  if (!m) throw new Oops('No draw fits these rules. Unblock a pair, allow swaps or add people.');
  const id = token(6), key = token(16);
  const ev = { title, day: /^\d{4}-\d\d-\d\d$/.test(b.day) ? b.day : '', names, pairs, noswap: !!b.noswap, orgkey: await sha(key), round: token(4), sealed: await sealAll(id, m) };
  await redis('SET', 'ev:' + id, JSON.stringify(ev), 'EX', TTL);
  return { id, key };
}
const sealAll = async (id, m) => { const k = await keyFor(id); return Promise.all(m.map(r => seal(k, r))); };

async function load(id) {
  const s = await redis('GET', 'ev:' + id);
  if (!s) throw new Oops("This event doesn't exist. Check the link with your organiser.", 404);
  const ev = JSON.parse(s), flat = await redis('HGETALL', 'cl:' + id + ':' + ev.round) || [], claims = {};
  for (let i = 0; i < flat.length; i += 2) claims[flat[i]] = flat[i + 1];
  return { ev, claims };
}
const cookie = (req, name) => (req.headers.get('cookie') || '').split(/;\s*/).find(c => c.startsWith(name + '='))?.slice(name.length + 1);
const matchOf = async (id, ev, pid) => ({ name: ev.names[pid], match: ev.names[await unseal(await keyFor(id), ev.sealed[pid])] });

async function mine(req, id, ev, claims) {
  const c = cookie(req, 'santa_' + id);
  if (!c) return null;
  const h = await sha(c), pid = Object.keys(claims).find(p => claims[p] === h);
  return pid === undefined ? null : matchOf(id, ev, Number(pid));
}

async function claim(req, id, b) {
  const { ev, claims } = await load(id), me = await mine(req, id, ev, claims);
  if (me) return J({ me });                                    // this browser has already had its turn
  const pid = b.pid;
  if (!Number.isInteger(pid) || !ev.names[pid]) throw new Oops('Pick your name from the list.');
  const t = token(24), ck = 'cl:' + id + ':' + ev.round;
  // HSETNX succeeds only once per name, even if two people tap at the same moment.
  if (!await redis('HSETNX', ck, String(pid), await sha(t))) throw new Oops(ev.names[pid] + "'s envelope has already been opened. If that wasn't you, tell the organiser.", 409);
  await redis('EXPIRE', ck, TTL);
  if ((await load(id)).ev.round !== ev.round) throw new Oops('The names were just redrawn. Please try again.', 409);
  const secure = new URL(req.url).hostname === 'localhost' ? '' : '; Secure';
  return J({ me: await matchOf(id, ev, pid) }, 200, { 'set-cookie': 'santa_' + id + '=' + t + '; Path=/; Max-Age=' + TTL + '; HttpOnly; SameSite=Lax' + secure });
}

async function redraw(id, b) {
  const { ev } = await load(id);
  if (await sha(String(b.key ?? '')) !== ev.orgkey) throw new Oops('Only the organiser can redraw.', 403);
  const m = draw(ev.names.length, ev.pairs, ev.noswap);
  if (!m) throw new Oops("That didn't work. Please try again.", 500);
  ev.round = token(4); ev.sealed = await sealAll(id, m);
  await redis('SET', 'ev:' + id, JSON.stringify(ev), 'EX', TTL);
  return J({ ok: true });
}

const handle = f => async req => {
  try {
    const id = new URL(req.url).searchParams.get('id') || '';
    if (id && !/^[0-9a-f]{12}$/.test(id)) throw new Oops("This link isn't complete. Copy the whole link.", 404);
    return await f(req, id);
  } catch (e) {
    if (!(e instanceof Oops)) console.error(e);
    return J({ error: e instanceof Oops ? e.message : 'Something went wrong. Please try again.' }, e instanceof Oops ? e.status : 500);
  }
};

export const GET = handle(async (req, id) => {
  if (!id) throw new Oops('Not found', 404);
  const { ev, claims } = await load(id);
  return J({ title: ev.title, day: ev.day, people: ev.names.map((name, pid) => ({ pid, name, opened: pid in claims })), me: await mine(req, id, ev, claims) });
});

export const POST = handle(async (req, id) => {
  if (!(req.headers.get('content-type') || '').startsWith('application/json')) throw new Oops('Bad request.');
  const t = await req.text();
  if (t.length > 30000) throw new Oops('That is too long.', 413);
  let b; try { b = JSON.parse(t) || {}; } catch { throw new Oops('Bad request.'); }
  if (b.action === 'create' && !id) return J(await createEvent(b));
  if (b.action === 'claim' && id) return claim(req, id, b);
  if (b.action === 'redraw' && id) return redraw(id, b);
  throw new Oops('Not found', 404);
});
