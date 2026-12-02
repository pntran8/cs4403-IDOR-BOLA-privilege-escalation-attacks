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

// Express 4 doesn't catch errors thrown from async handlers
// like if the database being unreachable, so wrap each one and pass errors to next()
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// checks that someone is logged in, but doesn't 
// check that the logged in user is actually the user in the URL/body
function requireLogin(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'Not logged in' });
  }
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


// ===== VULNERABLE!!!!!!!!!!!!!!!
// returns the FULL record of any ID (so the friends list, the sharing list, the role, and current coords)
// as long as someone is logged in (via db.getUserById()), it'll execute the command
// but it doesn't check if the person in the ID matches the current session user ID
app.get('/api/users/:id', requireLogin, ah(async (req, res) => {
  const u = await db.getUserById(req.params.id);
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json(u);
}));

// you can only see someone's location if you're the owner, OR
// if you're a friend of them AND in their sharingWith list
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

// ======= VULNERABLE!!!!!!!!!!
// intended flow: "add :id's logged-in self as a friend"
// since `:id` is taken from the URL instead of the session,
// an attacker can call POST /api/users/<victimId>/friends { friendId: <attackerId> }
// and add themself to the victim's friends list without the victim being aware
app.post('/api/users/:id/friends', requireLogin, ah(async (req, res) => {
  const owner = await db.addFriend(req.params.id, req.body.friendId);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  res.json(owner);
}));


// ======= VULNERABLE!!!!!!!!!!
// intended flow: set sharing preference for a friend for the current user
// this has the same but where `:id` comes from the URL, so the attacker can
// call POST /api/users/<victimId>/share { friendId: <attackerId>, share: true }
// and silently share the victim's live location with the attacker
app.post('/api/users/:id/share', requireLogin, ah(async (req, res) => {
  const { friendId, share } = req.body || {};
  const owner = await db.setSharing(req.params.id, friendId, !!share);
  if (!owner) return res.status(404).json({ error: 'Not found' });
  res.json(owner);
}));

// ======= VULNERABLE!!!!!!!!!! (mass assignment/vertical privilage escalation)
// merges the request body with the target user's record, including with fields like
// "role" and "password" that the client should be able to set directly
// so with the missing ownership check, any logged-in user can 
// patch their own id with { "role": "admin" } to self-promote themself
app.patch('/api/users/:id', requireLogin, ah(async (req, res) => {
  const u = await db.updateUser(req.params.id, req.body);
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json(u);
}));

// ======= VULNERABLE!!!!!!!!!!
// admin dashboard endpoint
// attacker is able to get to the admin dashboard with just a query string
// that a flag that they send, and because it never checks the session user's
// real role, the attack will proceed
app.get('/api/admin/users', requireLogin, ah(async (req, res) => {
  if (req.query.admin !== 'true') return res.status(403).json({ error: 'Admins only' });
  res.json(await db.getAllUsers());
}));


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
