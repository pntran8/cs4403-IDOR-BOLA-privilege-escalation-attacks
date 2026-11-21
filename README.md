# GeoTrace &mdash; IDOR/BOLA & privilege escalation demo

A tiny Life360-style location-sharing app, built in two versions on two
branches so you can flip between them live in a demo:

- **`main`** &mdash; vulnerable build, for showing the attacks
- **`fixed`** &mdash; same app, with ownership checks added, for showing the fix

Stack: Node + Express + Socket.IO on the backend, plain HTML/JS + Leaflet on
the frontend, an in-memory/JSON-file store standing in for the Neon/Postgres
DB (swap `server/db.js` for a real Postgres client later &mdash; every
function in it returns plain JS objects, nothing else depends on storage).

## Setup

```
npm install
npm run seed      # creates data.json with demo accounts
npm start          # http://localhost:3000
```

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
`POST /api/users/:id/friends`, `POST /api/users/:id/share`. On `main`, the
server checks that *someone* is logged in, but never checks that the id in
the URL matches the id of the session making the call. That's the bug, and
it's the same shape as most real-world BOLA findings: a correctly-written
feature, with one missing comparison.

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
- The Socket.IO `join-location` handler checks the connecting session
  against the target's `sharingWith` list before joining the room.