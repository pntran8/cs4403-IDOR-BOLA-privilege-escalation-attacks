const db = require('./db');

(async () => {
  await db.resetWithSeed([
    { username: 'alice', password: 'alicepw', displayName: 'Alice (victim)', lat: 42.2626, lng: -71.8023 },
    { username: 'bob', password: 'bobpw', displayName: 'Bob (attacker)', lat: 42.3601, lng: -71.0589 },
    { username: 'carol', password: 'carolpw', displayName: 'Carol', lat: 42.3736, lng: -71.1097 },
    { username: 'root', password: 'rootpw', displayName: 'Site Admin', role: 'admin', lat: null, lng: null }
  ]);

  console.log(`Seeded demo users into ${db.backend}: alice/alicepw, bob/bobpw, carol/carolpw, root/rootpw`);
  console.log('alice = victim, bob = attacker, root = admin account to escalate into');
  await db.close();
})().catch(async (err) => {
  console.error('Seeding failed:', err.message);
  await db.close();
  process.exit(1);
});
