# GeoTrace &mdash; IDOR/BOLA & privilege escalation demo

A tiny Life360-style location-sharing app, built in two versions on two
branches so you can flip between them live in a demo:

- **`main`** &mdash; vulnerable build, for showing the attacks
- **`fixed`** &mdash; same app, with ownership checks added, for showing the fix

Stack: Node + Express + Socket.IO on the backend, plain HTML/JS + Leaflet on
the frontend, and Postgres (Neon or Supabase) for the database. If no
database is configured, the app falls back to a local JSON file
(`server/data.json`), so the demo still runs offline.

## Setup

```
npm install
cp .env.example .env   # then paste your Neon/Supabase DATABASE_URL into .env
npm run seed           # creates the tables (server/schema.sql) + demo accounts
npm start              # http://localhost:3000
```

The startup log says which database is in use
(`using postgres database` or `using json-file database`). Skip the `.env`
step to use the JSON file.

### Database

| table             | what a row means |
|-------------------|------------------|
| `users`           | one account: `id SERIAL`, username, password, display name, role, last lat/lng, `location_on` |
| `friendships`     | `(owner_id, friend_id)`: friend_id is on owner_id's friend list |
| `location_shares` | `(owner_id, viewer_id)`: owner_id shares live location with viewer_id |

- **Neon:** create a project, copy the connection string from *Connect*
  (it ends in `?sslmode=require`) into `DATABASE_URL`.
- **Supabase:** *Project &rarr; Connect &rarr; Session pooler* connection
  string. If you get `self-signed certificate in certificate chain`, add
  `DATABASE_SSL=no-verify` to `.env`.
- `npm run seed` **drops and recreates** the three tables. Run it before each
  demo to reset to a clean state.
- User ids are `SERIAL` (1, 2, 3, &hellip;) on purpose so the IDOR is easy to
  show. Random UUIDs would make ids harder to guess but would **not** fix the
  bug. Guessing an id is the easy part; the server still has to check
  ownership. The fix on `fixed` is the ownership check, not the id format.
- `server/db.js` does no authorization at all. It is the same file on both
  branches. All the vulnerable and fixed logic lives in `server/index.js`.

Demo accounts (seeded by `npm run seed`):

| username | password | role  | note |
|----------|----------|-------|------|
| alice    | alicepw  | user  | victim |
| bob      | bobpw    | user  | attacker |
| carol    | carolpw  | user  | bystander |
| root     | rootpw   | admin | the role Bob will escalate into |

Open two browser profiles (or one normal + one incognito) and log in as
`alice` in one and `bob` in the other to role-play victim/attacker, or just
drive the attacks with `curl`/devtools as shown below &mdash; that's actually
closer to how a real attacker would do it, since the UI itself never sends
someone else's id.

## How the app is *supposed* to work

- Log in (`login.html`) &mdash; plain username/password check against the
  users table, no external auth provider.
- Search for friends (`search.html`) and add them.
- Your profile (`profile.html`) lists your friends and lets you toggle,
  per-friend, whether you share your live location with them. A "Start
  sharing" button uses `navigator.geolocation.watchPosition` and streams
  your coordinates over a Socket.IO room named `location-<yourId>`.
- Viewing a friend's page (`view.html?id=...`) offers a "View live location"
  button, which (if that friend has shared with you) fetches their last
  known position and joins their Socket.IO room for live updates on a
  Leaflet map.

Every one of those actions is implemented as a normal REST call that takes
the acting user's id from the **URL path or request body**, e.g.
`POST /api/users/:id/friends`, `POST /api/users/:id/share`. On `main`, two
of those routes check that *someone* is logged in, but never check that the
id in the URL matches the id of the session making the call. That's the
bug, and it's the same shape as most real-world BOLA findings: a
correctly-written feature, with one missing comparison.

Importantly, the *read* side (`GET /api/users/:id/location`, and the
Socket.IO `join-location` handler) is **not** the vulnerability on either
branch &mdash; both correctly enforce the real business rule (you must be
the owner, or be both a friend of theirs and in their `sharingWith` list)
even on `main`. A true stranger who never touches Alice's account at all
is refused, and so is Bob if he's only done one of the two steps below.
The vulnerability is narrowly that the two *write* endpoints
(`/friends`, `/share`) let an attacker forge both halves of that rule
using someone else's id, so the honest-looking check on the read side ends
up being satisfied by forged data instead of a real friendship and a real
consent click.

## The attack walkthrough (branch: `main`)

All of these use Bob's own valid session &mdash; he is never unauthenticated,
and his own role never changes until step 4. This is why it's *horizontal*
privilege escalation (steps 1&ndash;3) plus a separate *vertical* one
(steps 4&ndash;5).

```bash
# Log in as yourself (Bob) and as Alice, to get real session cookies
curl -s -c bob.jar   -X POST localhost:3000/api/login -d '{"username":"bob","password":"bobpw"}'   -H 'Content-Type: application/json'
curl -s -c alice.jar -X POST localhost:3000/api/login -d '{"username":"alice","password":"alicepw"}' -H 'Content-Type: application/json'

# 1) BOLA: Bob adds himself to ALICE's friend list, using Bob's own session
#    but Alice's id in the URL. Alice never clicked anything.
curl -s -b bob.jar -X POST localhost:3000/api/users/1/friends \
  -H 'Content-Type: application/json' -d '{"friendId":2}'

# 2) BOLA: Bob forces ALICE to start sharing her location WITH Bob.
curl -s -b bob.jar -X POST localhost:3000/api/users/1/share \
  -H 'Content-Type: application/json' -d '{"friendId":2,"share":true}'

# 3) BOLA read: Bob reads Alice's full private record (location, friends,
#    role) directly, with no dependency on steps 1-2 at all.
curl -s -b bob.jar localhost:3000/api/users/1

# 4) Mass assignment -> vertical privesc: Bob promotes himself to admin.
curl -s -b bob.jar -X PATCH localhost:3000/api/users/2 \
  -H 'Content-Type: application/json' -d '{"role":"admin"}'

# 5) BFLA: the "admin" endpoint is gated by a client-supplied query flag.
curl -s -b bob.jar "localhost:3000/api/admin/users?admin=true"
```

At the end of this, Alice has a friend she never approved, is silently
broadcasting her live location to Bob, and Bob has made himself an admin
&mdash; and nothing in the app ever notified Alice or logged what happened.
That absence of an audit trail is itself part of the lesson: a correct fix
usually pairs the authorization check with logging/notification of
sensitive changes.

For the Socket.IO angle: rooms are named `location-<id>`, using the same
small sequential integer as everywhere else. `join-location` does check the
friends-AND-shared rule, so a stranger can't just subscribe to `location-1`.
But after steps 1&ndash;2, Bob passes that check with forged data. When Bob
then opens his profile page, Alice shows up on his map and her marker moves
live whenever her phone sends a new position.

## The fix (branch: `fixed`)

```
git checkout fixed
npm install && npm run seed && npm start
```

Same routes, same URLs, same request shapes &mdash; the frontend code doesn't
change at all. What changes is that every handler now compares the id in
the request to `req.session.userId` (or checks the real sharing list)
before acting:

- `POST /api/users/:id/friends` and `POST /api/users/:id/share` now require
  `:id === req.session.userId` &mdash; you can only edit your own friend list
  and your own sharing preferences, never someone else's by swapping the id.
- `GET /api/users/:id` returns the full private record only when
  `:id === req.session.userId`; for anyone else it returns just the public
  fields (id, username, displayName).
- `GET /api/users/:id/location` returns coordinates only if the caller is
  the owner, or is **both** on that user's `friends` list **and** present
  in their `sharingWith` list — the intended rule is friendship AND an
  explicit share, not sharing alone, since `friends` and `sharingWith` are
  stored as two independent lists with nothing else tying them together.
- `POST /api/users/:id/share` additionally rejects sharing with anyone who
  isn't already a friend (`400`), so the two lists can't drift apart.
- `PATCH /api/users/:id` requires `:id === req.session.userId` and
  whitelists which fields a user can set on themselves (`displayName`
  only) &mdash; `role` and `password` can no longer be set this way at all,
  closing the mass-assignment path.
- `GET /api/admin/users` checks the *session's* stored role server-side
  instead of a client-supplied query flag.
- The Socket.IO `join-location` handler applies the same friends-AND-shared
  rule to the connecting session before joining the room.

Re-run the same `curl` walkthrough against the `fixed` branch:

| step | `main` | `fixed` |
|------|--------|---------|
| 1. add Bob to Alice's friends | `200`, Bob added | `403` |
| 2. force Alice to share with Bob | `200`, share added | `403` |
| 3. read Alice's record | `200`, full record incl. password, location, friends | `200`, only `id`, `username`, `displayName` |
| 4. `PATCH` role to admin | `200`, Bob is admin | `200`, but `role` is ignored (Bob is still `user`) |
| 5. `?admin=true` | `200`, every user's full record | `403` |

The legitimate flows (searching, adding your own friends, sharing your own
location, live map updates) still work exactly as before.

## Notes for your writeup

- Passwords are stored and compared in plaintext on purpose, to keep the
  demo minimal &mdash; call this out separately from the IDOR/BOLA findings,
  it's a different vulnerability class (improper credential storage) and a
  real fix would hash with bcrypt/argon2.
- Session cookies are signed with a hardcoded secret, and sessions live in
  `express-session`'s in-memory store (they are lost on restart). Fine for a
  local demo, not for anything deployed.
- Swapping the JSON file for Postgres didn't change the vulnerability or the
  fix. The bug lives entirely in the route handlers, not the storage layer.
  All SQL in `server/db.js` uses parameterized queries, so the database
  layer doesn't add a SQL injection bug on top of the ones being demoed.
