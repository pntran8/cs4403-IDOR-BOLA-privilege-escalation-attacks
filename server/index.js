// GeoTrace demo server — VULNERABLE BUILD (branch: main)
//
// This build intentionally contains BOLA/IDOR and mass-assignment bugs for
// a security training demo. See README.md for the attack walkthrough.

const express = require('express');
const session = require('express-session');
const http = require('http');
const path = require('path');
const { Server } = require('socket.io');
const db = require('./db');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const MODE = 'vulnerable';

app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));
const sessionMiddleware = session({
  secret: 'demo-secret-not-for-prod',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true }
});

app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);

// Express 4 doesn't catch errors thrown from async handlers (e.g. the
// database being unreachable), so wrap each one and pass errors to next().
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function requireLogin(req, res, next) {
  // Checks that *someone* is logged in — but, as written, every route below
  // only ever checks this. It never checks that the logged-in user is the
  // same user named in the URL/body. That gap is the whole vulnerability.
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  next();
}

function publicUser(u) {
  return { id: u.id, username: u.username, displayName: u.displayName };
}

app.get('/api/mode', (req, res) => res.json({ mode: MODE }));

app.post('/api/login', ah(async (req, res) => {
  const { username, password } = req.body || {};
  const user = await db.getUserByUsername(username);
  if (!user || user.password !== password) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  req.session.userId = user.id;
  res.json(publicUser(user));
}));

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', requireLogin, ah(async (req, res) => {
  const u = await db.getUserById(req.session.userId);
  res.json(u);
}));

app.get('/api/users/search', requireLogin, ah(async (req, res) => {
  res.json(await db.searchUsers(req.query.q));
}));

// --- VULNERABLE: BOLA ---
// Returns the FULL record for any :id (friends list, sharing list, role,
// current coordinates) as long as *some* user is logged in. It never checks
// that :id matches req.session.userId, so Alice's private record is visible
// to anyone who is merely logged in as anyone.
app.get('/api/users/:id', requireLogin, ah(async (req, res) => {
  const u = await db.getUserById(req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json(u);
}));

// The INTENDED business rule, enforced here exactly like the fixed build:
// you may see someone's location only if you're the owner, or if you are
// BOTH a friend of theirs AND present in their sharingWith list. This
// endpoint is not the vulnerability — it correctly refuses a stranger.
// The vulnerability is that the two endpoints below (friends, share) let
// an attacker forge their way into "friend" and "shared with" without
// ever having to pass through this check honestly.
function canViewLocation(owner, viewerId) {
  return owner.friends.includes(viewerId) && owner.sharingWith.includes(viewerId);
}

app.get('/api/users/:id/location', requireLogin, ah(async (req, res) => {
  const u = await db.getUserById(req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  const isOwner = Number(req.params.id) === req.session.userId;
  if (!isOwner && !canViewLocation(u, req.session.userId)) {
    return res.status(403).json({ error: 'This user has not shared their location with you' });
  }
  res.json({ lat: u.lat, lng: u.lng, locationOn: u.locationOn });
}));

// --- VULNERABLE: BOLA ---
// Intended flow: "add :id's logged-in self as a friend". Because :id is
// taken from the URL instead of the session, an attacker can call
// POST /api/users/<victimId>/friends { friendId: <attackerId> }
// and add themselves to the VICTIM's friends list without Alice doing
// anything or being notified.
app.post('/api/users/:id/friends', requireLogin, ah(async (req, res) => {
  const owner = await db.addFriend(req.params.id, req.body.friendId);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  res.json(owner);
}));

// --- VULNERABLE: BOLA ---
// Intended flow: "remove a friend from MY OWN list" (also stops sharing my
// location with them). Same missing ownership check as the add route, so
// DELETE /api/users/<victimId>/friends/<friendId> lets an attacker remove
// people from Alice's friend list. The fixed branch adds requireSelf here.
app.delete('/api/users/:id/friends/:friendId', requireLogin, ah(async (req, res) => {
  const owner = await db.removeFriend(req.params.id, req.params.friendId);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  res.json(owner);
}));

// --- VULNERABLE: BOLA ---
// Intended flow: "set MY OWN sharing preference for a friend". Same bug:
// :id comes from the URL, so an attacker can call
// POST /api/users/<victimId>/share { friendId: <attackerId>, share: true }
// and force Alice to start sharing her live location with Bob.
app.post('/api/users/:id/share', requireLogin, ah(async (req, res) => {
  const { friendId, share } = req.body || {};
  const owner = await db.setSharing(req.params.id, friendId, !!share);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  res.json(owner);
}));

// --- VULNERABLE: Mass assignment / vertical privilege escalation ---
// Blindly merges the request body into the target user record, including
// fields like "role" and "password" that a client should never be able to
// set directly. Combined with the missing ownership check, any logged-in
// user can PATCH their own id with { "role": "admin" } to self-promote.
app.patch('/api/users/:id', requireLogin, ah(async (req, res) => {
  const u = await db.updateUser(req.params.id, req.body);
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json(u);
}));

// --- VULNERABLE: BFLA (broken function-level authz) ---
// "Admin" dashboard endpoint gated only by a query string flag the CLIENT
// sends, never by checking req.session's actual role server-side.
app.get('/api/admin/users', requireLogin, ah(async (req, res) => {
  if (req.query.admin !== 'true') return res.status(403).json({ error: 'Admins only' });
  res.json(await db.getAllUsers());
}));

// Socket.IO rooms are named by sequential, guessable user id
// ("location-<id>"). The join itself DOES check the same friends-AND-
// shared rule as the HTTP route above — so, like that route, joining a
// room is not the vulnerability. What's vulnerable is that an attacker
// can get themselves into "friend" and "shared with" state dishonestly
// via the unprotected HTTP endpoints above, and this check has no way to
// tell the difference between that and a real friendship.


io.on('connection', (socket) => {
  const sess = socket.request.session;

  socket.on('join-location', async ({ userId } = {}) => {
    if (!sess || !sess.userId) return;
    const target = await db.getUserById(userId).catch(() => null);
    if (!target) return;
    const isOwner = Number(userId) === sess.userId;
    if (!isOwner && !canViewLocation(target, sess.userId)) return;
    socket.join(`location-${userId}`);
  });

  socket.on('broadcast-location', async ({ userId, lat, lng } = {}) => {
    if (!sess || sess.userId !== Number(userId)) return; // can only broadcast your own position
    try {
      await db.setLocation(userId, lat, lng);
    } catch (err) {
      console.error('setLocation failed:', err.message);
      return;
    }
    io.to(`location-${userId}`).emit('location-update', { userId, lat, lng });
  });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Server error' });
});

const PORT = process.env.PORT || 3000;
db.init()
  .then(() => {
    server.listen(PORT, () => {
      console.log(`GeoTrace [${MODE.toUpperCase()}] using ${db.backend} database`);
      console.log(`Listening on http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error(`Could not connect to the ${db.backend} database:`, err.message);
    process.exit(1);
  });
