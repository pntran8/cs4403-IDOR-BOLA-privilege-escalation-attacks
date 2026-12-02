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

const sessionMiddleware = session({
  secret: 'demo-secret-not-for-prod',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true }
});

app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);

const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function requireLogin(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in' });
  next();
}

// FIX
// the check to make sure that the user in the API call is the actual
// session user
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

// FIX
// the full private record of the user in :id is only
// accessible if the current session user is that person
// everyone else gets just the public fields only
app.get('/api/users/:id', requireLogin, ah(async (req, res) => {
  const u = await db.getUserById(req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  if (Number(req.params.id) === req.session.userId) return res.json(u);
  res.json(publicUser(u));
}));

function canViewLocation(owner, viewerId) {
  return owner.friends.includes(viewerId) && owner.sharingWith.includes(viewerId);
}

// FIX
// the location is only readable to the current session user OR
// by a friend that the user has explicitly shared their location with
app.get('/api/users/:id/location', requireLogin, ah(async (req, res) => {
  const u = await db.getUserById(req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  const isOwner = Number(req.params.id) === req.session.userId;
  if (!isOwner && !canViewLocation(u, req.session.userId)) {
    return res.status(403).json({ error: 'This user has not shared their location with you' });
  }
  res.json({ lat: u.lat, lng: u.lng, locationOn: u.locationOn });
}));

// FIX
// you can only add friends to your own list (current session user)
app.post('/api/users/:id/friends', requireLogin, requireSelf, ah(async (req, res) => {
  const owner = await db.addFriend(req.params.id, req.body.friendId);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  res.json(owner);
}));

// FIX
// only you can set your own sharing pref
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

// FIX
// in addition to the the ownership check,
// the request body is whitelisted field by field instead of allowing
// every field to be accessible and modifiable
// so the role and password can't be set through this endpoint anymore
app.patch('/api/users/:id', requireLogin, requireSelf, ah(async (req, res) => {
  const allowed = {};
  if (typeof req.body.displayName === 'string') allowed.displayName = req.body.displayName;
  const u = await db.updateUser(req.params.id, allowed);
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json(u);
}));

// FIX
// now checks against the session's actual stored role, and not just a client
// supplied query flag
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
