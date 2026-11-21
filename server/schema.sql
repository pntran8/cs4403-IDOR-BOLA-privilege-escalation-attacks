-- GeoTrace database schema (Postgres: Neon or Supabase).
--
-- `npm run seed` runs this file for you. You can also paste it into the
-- Neon or Supabase SQL editor by hand.
--
-- Design notes for the writeup:
--   * users.id is a SERIAL (1, 2, 3, ...) ON PURPOSE. Predictable ids are
--     what make the IDOR easy to demo. Switching to UUIDs would only HIDE
--     the bug (security through obscurity). The real fix is the ownership
--     check in server/index.js on the `fixed` branch.
--   * friendships and location_shares are one-directional rows:
--     (owner_id, friend_id) means "friend_id is on owner_id's friend list".
--     (owner_id, viewer_id) means "owner_id shares live location with viewer_id".
--     This matches the app's `friends` / `sharingWith` arrays exactly.
--   * Passwords are plaintext to keep the demo small. This is a separate
--     vulnerability class (CWE-256). A real app would store a bcrypt/argon2 hash.

DROP TABLE IF EXISTS location_shares;
DROP TABLE IF EXISTS friendships;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
  id            SERIAL PRIMARY KEY,
  username      TEXT NOT NULL UNIQUE,
  password      TEXT NOT NULL,
  display_name  TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  lat           DOUBLE PRECISION,
  lng           DOUBLE PRECISION,
  location_on   BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE UNIQUE INDEX users_username_lower_idx ON users (LOWER(username));

CREATE TABLE friendships (
  owner_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  friend_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (owner_id, friend_id)
);

CREATE TABLE location_shares (
  owner_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  viewer_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (owner_id, viewer_id)
);
