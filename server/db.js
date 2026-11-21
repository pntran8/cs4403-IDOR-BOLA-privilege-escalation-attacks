// GeoTrace data layer.
//
// Two interchangeable backends behind the same async API:
//
//   * Postgres (Neon or Supabase): used when DATABASE_URL is set in .env.
//     Schema lives in server/schema.sql.
//   * JSON file (server/data.json): used when DATABASE_URL is NOT set, so
//     the demo still runs offline with no account anywhere.
//
// Every function returns plain JS objects shaped like this, whichever
// backend is active:
//
//   { id, username, password, displayName, role, lat, lng, locationOn,
//     friends: [ids], sharingWith: [ids] }
//
// IMPORTANT FOR THE WRITEUP: this layer does NO authorization. It does what
// it's told for whatever id it's given. Deciding *who* may act on *which*
// id is the route handlers' job (server/index.js), and that is where the
// IDOR/BOLA bug lives on `main` and where the fix lives on `fixed`. Changing
// the database does not change the vulnerability.

require('dotenv').config({ path: require('path').join(__dirname, '..', '.env'), quiet: true });

const fs = require('fs');
const path = require('path');

const USE_PG = Boolean(process.env.DATABASE_URL);

// ---------------------------------------------------------------------------
// Postgres backend
// ---------------------------------------------------------------------------

let pool = null;

function pgPool() {
  if (pool) return pool;
  const { Pool } = require('pg');
  const config = { connectionString: process.env.DATABASE_URL };
  // Supabase's pooler can fail strict certificate checks in Node
  // ("self-signed certificate in certificate chain"). Setting
  // DATABASE_SSL=no-verify keeps the connection encrypted but skips cert
  // verification. Fine for a class demo; don't do this in production.
  if (process.env.DATABASE_SSL === 'no-verify') {
    config.ssl = { rejectUnauthorized: false };
  }
  pool = new Pool(config);
  return pool;
}

async function q(text, params) {
  return pgPool().query(text, params);
}

// One query that returns a user row plus its friends / sharingWith arrays,
// already in the camelCase shape the rest of the app expects.
const USER_SELECT = `
  SELECT u.id,
         u.username,
         u.password,
         u.display_name AS "displayName",
         u.role,
         u.lat,
         u.lng,
         u.location_on  AS "locationOn",
         COALESCE((SELECT array_agg(f.friend_id ORDER BY f.created_at)
                     FROM friendships f WHERE f.owner_id = u.id), '{}') AS friends,
         COALESCE((SELECT array_agg(s.viewer_id ORDER BY s.created_at)
                     FROM location_shares s WHERE s.owner_id = u.id), '{}') AS "sharingWith"
    FROM users u`;

// Which request-body keys map to which columns in updateUser(). Unknown
// keys are ignored because column names can't be sent as SQL parameters,
// and interpolating arbitrary keys would add a SQL injection bug on top of
// the ones we're demoing.
//
// NOTE: `role` and `password` ARE in this list on purpose. The DB layer
// is a dumb setter. On `main`, PATCH /api/users/:id passes the whole
// request body straight through, so {"role":"admin"} works. That's the
// mass-assignment bug. The `fixed` branch whitelists displayName in the
// route before it ever reaches this function.
const UPDATABLE_COLUMNS = {
  username: 'username',
  password: 'password',
  displayName: 'display_name',
  role: 'role',
  lat: 'lat',
  lng: 'lng',
  locationOn: 'location_on'
};

function toId(x) {
  const n = Number(x);
  return Number.isInteger(n) && n > 0 ? n : null;
}

const pg = {
  async init() {
    await q('SELECT 1');
  },

  async resetWithSeed(seedUsers) {
    const schema = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
    await q(schema);
    for (const u of seedUsers) {
      await q(
        `INSERT INTO users (username, password, display_name, role, lat, lng)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [u.username, u.password, u.displayName, u.role || 'user', u.lat ?? null, u.lng ?? null]
      );
    }
  },

  async getAllUsers() {
    const { rows } = await q(`${USER_SELECT} ORDER BY u.id`);
    return rows;
  },

  async getUserById(id) {
    const uid = toId(id);
    if (!uid) return undefined;
    const { rows } = await q(`${USER_SELECT} WHERE u.id = $1`, [uid]);
    return rows[0];
  },

  async getUserByUsername(username) {
    const { rows } = await q(`${USER_SELECT} WHERE LOWER(u.username) = LOWER($1)`, [String(username ?? '')]);
    return rows[0];
  },

  async searchUsers(query) {
    const like = `%${String(query || '').toLowerCase()}%`;
    const { rows } = await q(
      `SELECT id, username, display_name AS "displayName"
         FROM users
        WHERE LOWER(username) LIKE $1 OR LOWER(display_name) LIKE $1
        ORDER BY id`,
      [like]
    );
    return rows;
  },

  async updateUser(id, patch) {
    const uid = toId(id);
    if (!uid) return null;
    const sets = [];
    const values = [];
    for (const [key, value] of Object.entries(patch || {})) {
      const col = UPDATABLE_COLUMNS[key];
      if (!col) continue;
      values.push(value);
      sets.push(`${col} = $${values.length}`);
    }
    if (sets.length) {
      values.push(uid);
      await q(`UPDATE users SET ${sets.join(', ')} WHERE id = $${values.length}`, values);
    }
    return (await pg.getUserById(uid)) || null;
  },

  async addFriend(ownerId, friendId) {
    const oid = toId(ownerId);
    const fid = toId(friendId);
    if (!oid) return null;
    if (fid) {
      // Only inserts if the friend actually exists; duplicates are a no-op.
      await q(
        `INSERT INTO friendships (owner_id, friend_id)
         SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM users WHERE id = $2)
         ON CONFLICT DO NOTHING`,
        [oid, fid]
      );
    }
    return (await pg.getUserById(oid)) || null;
  },

  // Removes friendId from ownerId's friend list. Also stops ownerId sharing
  // their location with that person; otherwise re-adding them later would
  // silently resume sharing without the owner clicking "Share" again.
  async removeFriend(ownerId, friendId) {
    const oid = toId(ownerId);
    const fid = toId(friendId);
    if (!oid) return null;
    if (fid) {
      await q('DELETE FROM friendships WHERE owner_id = $1 AND friend_id = $2', [oid, fid]);
      await q('DELETE FROM location_shares WHERE owner_id = $1 AND viewer_id = $2', [oid, fid]);
    }
    return (await pg.getUserById(oid)) || null;
  },

  async setSharing(ownerId, friendId, share) {
    const oid = toId(ownerId);
    const fid = toId(friendId);
    if (!oid) return null;
    if (fid) {
      if (share) {
        await q(
          `INSERT INTO location_shares (owner_id, viewer_id)
           SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM users WHERE id = $2)
           ON CONFLICT DO NOTHING`,
          [oid, fid]
        );
      } else {
        await q('DELETE FROM location_shares WHERE owner_id = $1 AND viewer_id = $2', [oid, fid]);
      }
    }
    return (await pg.getUserById(oid)) || null;
  },

  async setLocation(id, lat, lng) {
    const uid = toId(id);
    if (!uid) return null;
    await q('UPDATE users SET lat = $1, lng = $2, location_on = TRUE WHERE id = $3', [lat, lng, uid]);
    return (await pg.getUserById(uid)) || null;
  },

  async close() {
    if (pool) await pool.end();
    pool = null;
  }
};

// ---------------------------------------------------------------------------
// JSON-file backend (offline fallback; same behaviour as the original stub)
// ---------------------------------------------------------------------------

const DATA_FILE = path.join(__dirname, 'data.json');
let state = { users: [], nextId: 1 };

function saveJson() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(state, null, 2));
}

const json = {
  async init() {
    if (fs.existsSync(DATA_FILE)) {
      state = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    }
  },

  async resetWithSeed(seedUsers) {
    state = { users: [], nextId: 1 };
    for (const u of seedUsers) {
      state.users.push({
        id: state.nextId++,
        username: u.username,
        password: u.password,
        displayName: u.displayName,
        role: u.role || 'user',
        lat: u.lat ?? null,
        lng: u.lng ?? null,
        locationOn: false,
        friends: [],
        sharingWith: []
      });
    }
    saveJson();
  },

  async getAllUsers() {
    return state.users;
  },

  async getUserById(id) {
    return state.users.find(u => u.id === Number(id));
  },

  async getUserByUsername(username) {
    return state.users.find(u => u.username.toLowerCase() === String(username).toLowerCase());
  },

  async searchUsers(query) {
    const s = String(query || '').toLowerCase();
    return state.users
      .filter(u => u.username.toLowerCase().includes(s) || u.displayName.toLowerCase().includes(s))
      .map(u => ({ id: u.id, username: u.username, displayName: u.displayName }));
  },

  async updateUser(id, patch) {
    const u = await json.getUserById(id);
    if (!u) return null;
    Object.assign(u, patch);
    saveJson();
    return u;
  },

  async addFriend(ownerId, friendId) {
    const owner = await json.getUserById(ownerId);
    if (!owner) return null;
    if (!owner.friends.includes(Number(friendId))) owner.friends.push(Number(friendId));
    saveJson();
    return owner;
  },

  async removeFriend(ownerId, friendId) {
    const owner = await json.getUserById(ownerId);
    if (!owner) return null;
    const fid = Number(friendId);
    owner.friends = owner.friends.filter(id => id !== fid);
    owner.sharingWith = owner.sharingWith.filter(id => id !== fid);
    saveJson();
    return owner;
  },

  async setSharing(ownerId, friendId, share) {
    const owner = await json.getUserById(ownerId);
    if (!owner) return null;
    const fid = Number(friendId);
    owner.sharingWith = owner.sharingWith.filter(id => id !== fid);
    if (share) owner.sharingWith.push(fid);
    saveJson();
    return owner;
  },

  async setLocation(id, lat, lng) {
    const u = await json.getUserById(id);
    if (!u) return null;
    u.lat = lat;
    u.lng = lng;
    u.locationOn = true;
    saveJson();
    return u;
  },

  async close() {}
};

module.exports = {
  backend: USE_PG ? 'postgres' : 'json-file',
  ...(USE_PG ? pg : json)
};
