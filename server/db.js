// Minimal in-memory "database" with JSON-file persistence.
//
// This stands in for the Neon/Postgres database mentioned in the project
// doc. Swapping this module for a real Postgres client later is a drop-in
// change — every function below returns plain objects/arrays, nothing here
// depends on the storage engine.
//
// Schema (per user):
//   id            sequential integer (intentionally predictable for the demo)
//   username      string, unique
//   password      plaintext string (demo only — never do this in a real app)
//   displayName   string
//   role          "user" | "admin"
//   lat, lng      last known coordinates (null if never shared)
//   locationOn    boolean — is this user currently broadcasting location at all
//   friends       array of user ids
//   sharingWith   array of user ids this user has chosen to share live location with

const fs = require('fs');
const path = require('path');

const DATA_FILE = path.join(__dirname, 'data.json');

let state = { users: [], nextId: 1 };

function load() {
  if (fs.existsSync(DATA_FILE)) {
    state = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  }
}

function save() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(state, null, 2));
}

function resetWithSeed(seedUsers) {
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
  save();
}

function getAllUsers() {
  return state.users;
}

function getUserById(id) {
  return state.users.find(u => u.id === Number(id));
}

function getUserByUsername(username) {
  return state.users.find(u => u.username.toLowerCase() === String(username).toLowerCase());
}

function searchUsers(query) {
  const q = String(query || '').toLowerCase();
  return state.users
    .filter(u => u.username.toLowerCase().includes(q) || u.displayName.toLowerCase().includes(q))
    .map(u => ({ id: u.id, username: u.username, displayName: u.displayName }));
}

function updateUser(id, patch) {
  const u = getUserById(id);
  if (!u) return null;
  Object.assign(u, patch);
  save();
  return u;
}

function addFriend(ownerId, friendId) {
  const owner = getUserById(ownerId);
  if (!owner) return null;
  if (!owner.friends.includes(Number(friendId))) owner.friends.push(Number(friendId));
  save();
  return owner;
}

function setSharing(ownerId, friendId, share) {
  const owner = getUserById(ownerId);
  if (!owner) return null;
  const fid = Number(friendId);
  owner.sharingWith = owner.sharingWith.filter(id => id !== fid);
  if (share) owner.sharingWith.push(fid);
  save();
  return owner;
}

function setLocation(id, lat, lng) {
  const u = getUserById(id);
  if (!u) return null;
  u.lat = lat;
  u.lng = lng;
  u.locationOn = true;
  save();
  return u;
}

module.exports = {
  load,
  save,
  resetWithSeed,
  getAllUsers,
  getUserById,
  getUserByUsername,
  searchUsers,
  updateUser,
  addFriend,
  setSharing,
  setLocation
};
