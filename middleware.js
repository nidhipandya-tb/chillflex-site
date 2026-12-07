// Password gate + no-index for the whole site (Vercel Routing Middleware).
// The password lives in the Vercel env var SITE_PASSWORD — never in this file.
// Visitors see a password page; after a correct password they get a cookie
// that keeps them signed in for 30 days (or until the password changes).

export const config = {
  matcher: '/:path*',
};

const NOINDEX = 'noindex, nofollow, noarchive, nosnippet';
const COOKIE = '__site_auth';
const LOGIN_PATH = '/__site-login';
const MAX_AGE = 60 * 60 * 24 * 30; // 30 days

async function tokenFor(password) {
  const data = new TextEncoder().encode('site-gate-v1:' + password);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function readCookie(request, name) {
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return '';
}

function safeNext(value) {
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//') ? value : '/';
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function loginPage(next, error, status = 401) {
  const html = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Password required</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,-apple-system,sans-serif;background:#f6f6f4;color:#1a1a1a}
  form{background:#fff;padding:32px;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.08);width:min(340px,88vw)}
  h1{font-size:18px;margin:0 0 16px}
  input{width:100%;box-sizing:border-box;padding:10px 12px;font-size:16px;border:1px solid #ccc;border-radius:8px}
  button{margin-top:12px;width:100%;padding:10px;font-size:16px;border:0;border-radius:8px;background:#1a1a1a;color:#fff;cursor:pointer}
  p{color:#b42318;font-size:14px;margin:10px 0 0}
</style></head>
<body><form method="POST" action="${LOGIN_PATH}">
<h1>This site is password protected</h1>
<input type="password" name="password" placeholder="Password" autofocus required autocomplete="current-password">
<input type="hidden" name="next" value="${escapeHtml(next)}">
<button type="submit">Enter</button>
${error ? '<p>Incorrect password. Try again.</p>' : ''}
</form></body></html>`;
  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'X-Robots-Tag': NOINDEX,
      'Cache-Control': 'no-store',
    },
  });
}

export default async function middleware(request) {
  const url = new URL(request.url);

  // Tell crawlers not to index anything.
  if (url.pathname === '/robots.txt') {
    return new Response('User-agent: *\nDisallow: /\n', {
      headers: { 'Content-Type': 'text/plain', 'X-Robots-Tag': NOINDEX },
    });
  }

  const expected = process.env.SITE_PASSWORD;
  if (!expected) {
    // Fail closed: if the password isn't configured, nobody gets in.
    return new Response('This site is locked.', {
      status: 503,
      headers: { 'X-Robots-Tag': NOINDEX, 'Cache-Control': 'no-store' },
    });
  }

  const token = await tokenFor(expected);

  // Password form submission.
  if (url.pathname === LOGIN_PATH && request.method === 'POST') {
    let password = '';
    let next = '/';
    try {
      const form = await request.formData();
      password = String(form.get('password') || '');
      next = safeNext(String(form.get('next') || '/'));
    } catch {
      // fall through with empty password
    }
    if (safeEqual(await tokenFor(password), token)) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: next,
          'Set-Cookie': `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${MAX_AGE}`,
          'Cache-Control': 'no-store',
          'X-Robots-Tag': NOINDEX,
        },
      });
    }
    return loginPage(next, true);
  }

  // Already signed in: continue to the site.
  if (safeEqual(readCookie(request, COOKIE), token)) {
    return;
  }

  return loginPage(url.pathname + url.search, false);
}
