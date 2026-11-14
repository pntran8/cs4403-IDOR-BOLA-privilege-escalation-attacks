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

db.load();

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const MODE = 'fixed';

app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(session({
  secret: 'demo-secret-not-for-prod',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true }
}));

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
  return (req, res, next) => {
    const me = db.getUserById(req.session.userId);
    if (!me || me.role !== role) return res.status(403).json({ error: `${role}s only` });
    next();
  };
}

function publicUser(u) {
  return { id: u.id, username: u.username, displayName: u.displayName };
}

app.get('/api/mode', (req, res) => res.json({ mode: MODE }));

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = db.getUserByUsername(username);
  if (!user || user.password !== password) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  req.session.userId = user.id;
  res.json(publicUser(user));
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', requireLogin, (req, res) => {
  const u = db.getUserById(req.session.userId);
  res.json(u);
});

app.get('/api/users/search', requireLogin, (req, res) => {
  res.json(db.searchUsers(req.query.q));
});

// FIX (BOLA): the full private record (friends, sharingWith, role, raw
// coordinates) is only returned to the owner. Anyone else gets the public
// fields only, however they are logged in.
app.get('/api/users/:id', requireLogin, (req, res) => {
  const u = db.getUserById(req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  if (Number(req.params.id) === req.session.userId) return res.json(u);
  res.json(publicUser(u));
});

// FIX (BOLA): location is only readable by the owner, or by someone the
// owner has explicitly put in their own sharingWith list.
app.get('/api/users/:id/location', requireLogin, (req, res) => {
  const u = db.getUserById(req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  const isOwner = Number(req.params.id) === req.session.userId;
  const isSharedWithMe = u.sharingWith.includes(req.session.userId);
  if (!isOwner && !isSharedWithMe) {
    return res.status(403).json({ error: 'This user has not shared their location with you' });
  }
  res.json({ lat: u.lat, lng: u.lng, locationOn: u.locationOn });
});

// FIX (BOLA): you can only add friends to YOUR OWN list.
app.post('/api/users/:id/friends', requireLogin, requireSelf, (req, res) => {
  const owner = db.addFriend(req.params.id, req.body.friendId);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  res.json(owner);
});

// FIX (BOLA): you can only set YOUR OWN sharing preferences.
app.post('/api/users/:id/share', requireLogin, requireSelf, (req, res) => {
  const { friendId, share } = req.body || {};
  const owner = db.setSharing(req.params.id, friendId, !!share);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  res.json(owner);
});

// FIX (mass assignment + vertical privesc): ownership-checked, AND the
// request body is whitelisted field-by-field instead of merged wholesale.
// role/password can no longer be set through this endpoint at all.
app.patch('/api/users/:id', requireLogin, requireSelf, (req, res) => {
  const allowed = {};
  if (typeof req.body.displayName === 'string') allowed.displayName = req.body.displayName;
  const u = db.updateUser(req.params.id, allowed);
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json(u);
});

// FIX (BFLA): gated by the session's actual stored role, not a
// client-supplied query flag.
app.get('/api/admin/users', requireLogin, requireRole('admin'), (req, res) => {
  res.json(db.getAllUsers());
});

// Socket.IO: FIX — a client can only join another user's live-location
// room if that user has actually shared with the connecting session.
// The session is read from the same cookie Express uses, via the
// handshake headers, so this check uses the real logged-in identity.
const sessionMiddleware = session({
  secret: 'demo-secret-not-for-prod',
  resave: false,
  saveUninitialized: false
});

io.engine.use(sessionMiddleware);

io.on('connection', (socket) => {
  const sess = socket.request.session;

  socket.on('join-location', ({ userId }) => {
    if (!sess || !sess.userId) return;
    const target = db.getUserById(userId);
    if (!target) return;
    const isOwner = Number(userId) === sess.userId;
    const isSharedWithMe = target.sharingWith.includes(sess.userId);
    if (!isOwner && !isSharedWithMe) return; // silently refuse, same as the HTTP route
    socket.join(`location-${userId}`);
  });

  socket.on('broadcast-location', ({ userId, lat, lng }) => {
    if (!sess || sess.userId !== Number(userId)) return; // can only broadcast your own position
    db.setLocation(userId, lat, lng);
    io.to(`location-${userId}`).emit('location-update', { userId, lat, lng });
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`GeoTrace [${MODE.toUpperCase()}] listening on http://localhost:${PORT}`);
});
