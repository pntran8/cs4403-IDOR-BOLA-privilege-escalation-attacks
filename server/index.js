// GeoTrace demo server — FIXED BUILD (branch: fixed)
//
// Same routes and request shapes as the vulnerable build (see README.md),
// but every handler now checks that the acting session actually owns the
// resource it's touching, instead of trusting the id in the URL/body.

const express = require('express');
const session = require('express-session');
const http = require('http');
const path = require('path');
const { Server } = require('socket.io');
const db = require('./db');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const MODE = 'fixed';

app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));
// ONE session middleware shared by Express and Socket.IO. (An earlier
// version created a second session() for Socket.IO; each call gets its own
// in-memory store, so sockets never saw the login and live location broke.)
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
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  next();
}

// FIX: a real ownership check, used by every route below that touches a
// specific user's data. This one comparison is what was missing on `main`.
function requireSelf(req, res, next) {
  if (Number(req.params.id) !== req.session.userId) {
    return res.status(403).json({ error: 'You can only do this for your own account' });
  }
  next();
}

function requireRole(role) {
  return ah(async (req, res, next) => {
    const me = await db.getUserById(req.session.userId);
    if (!me || me.role !== role) return res.status(403).json({ error: `${role}s only` });
    next();
  });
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

// FIX (BOLA): the full private record (friends, sharingWith, role, raw
// coordinates) is only returned to the owner. Anyone else gets the public
// fields only, however they are logged in.
app.get('/api/users/:id', requireLogin, ah(async (req, res) => {
  const u = await db.getUserById(req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  if (Number(req.params.id) === req.session.userId) return res.json(u);
  res.json(publicUser(u));
}));

// A viewer may see someone's location only if they are the owner, OR if
// BOTH halves of the intended rule hold: the two are actually friends
// *and* the owner has put the viewer in sharingWith. Checking sharingWith
// alone (as an earlier version of this fix did) isn't enough, since
// friends and sharingWith are stored as two independent lists with no
// referential link between them.
function canViewLocation(owner, viewerId) {
  return owner.friends.includes(viewerId) && owner.sharingWith.includes(viewerId);
}

// FIX (BOLA): location is only readable by the owner, or by a friend the
// owner has explicitly shared with (both conditions required).
app.get('/api/users/:id/location', requireLogin, ah(async (req, res) => {
  const u = await db.getUserById(req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  const isOwner = Number(req.params.id) === req.session.userId;
  if (!isOwner && !canViewLocation(u, req.session.userId)) {
    return res.status(403).json({ error: 'This user has not shared their location with you' });
  }
  res.json({ lat: u.lat, lng: u.lng, locationOn: u.locationOn });
}));

// FIX (BOLA): you can only add friends to YOUR OWN list.
app.post('/api/users/:id/friends', requireLogin, requireSelf, ah(async (req, res) => {
  const owner = await db.addFriend(req.params.id, req.body.friendId);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  res.json(owner);
}));

// FIX (BOLA): you can only set YOUR OWN sharing preferences, and only for
// someone who is actually on your friends list — sharing with a
// non-friend is a logic error, not just a security one.
app.post('/api/users/:id/share', requireLogin, requireSelf, ah(async (req, res) => {
  const { friendId, share } = req.body || {};
  const owner = await db.getUserById(req.params.id);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  if (!owner.friends.includes(Number(friendId))) {
    return res.status(400).json({ error: 'You can only share your location with a friend' });
  }
  const updated = await db.setSharing(req.params.id, friendId, !!share);
  res.json(updated);
}));

// FIX (mass assignment + vertical privesc): ownership-checked, AND the
// request body is whitelisted field-by-field instead of merged wholesale.
// role/password can no longer be set through this endpoint at all.
app.patch('/api/users/:id', requireLogin, requireSelf, ah(async (req, res) => {
  const allowed = {};
  if (typeof req.body.displayName === 'string') allowed.displayName = req.body.displayName;
  const u = await db.updateUser(req.params.id, allowed);
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json(u);
}));

// FIX (BFLA): gated by the session's actual stored role, not a
// client-supplied query flag.
app.get('/api/admin/users', requireLogin, requireRole('admin'), ah(async (req, res) => {
  res.json(await db.getAllUsers());
}));

// Socket.IO: FIX — a client can only join another user's live-location
// room if that user has actually shared with the connecting session.
// The session comes from the same sessionMiddleware Express uses (see the
// top of this file), so this check uses the real logged-in identity.

io.on('connection', (socket) => {
  const sess = socket.request.session;

  socket.on('join-location', async ({ userId } = {}) => {
    if (!sess || !sess.userId) return;
    const target = await db.getUserById(userId).catch(() => null);
    if (!target) return;
    const isOwner = Number(userId) === sess.userId;
    if (!isOwner && !canViewLocation(target, sess.userId)) return; // same friends-AND-shared rule as the HTTP route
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
