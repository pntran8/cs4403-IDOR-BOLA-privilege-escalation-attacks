async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    ...opts
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

async function showModeBanner() {
  try {
    const { mode } = await api('/api/mode');
    const el = document.getElementById('mode-banner');
    if (!el) return;
    el.textContent = mode === 'vulnerable'
      ? 'DEMO BUILD \u2014 VULNERABLE (branch: main) \u2014 IDOR/BOLA + privilege escalation intentionally present'
      : 'DEMO BUILD \u2014 FIXED (branch: fixed) \u2014 ownership checks enforced';
    el.className = 'mode-banner ' + mode;
  } catch (e) { /* ignore */ }
}

function requireSession(redirectTo = 'login.html') {
  return api('/api/me').catch(() => { window.location.href = redirectTo; });
}

document.addEventListener('DOMContentLoaded', showModeBanner);
