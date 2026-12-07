// Password gate + no-index for the whole site (Vercel Routing Middleware).
// The password lives in the Vercel env var SITE_PASSWORD — never in this file.
// Any username works; only the password is checked.

export const config = {
  matcher: '/:path*',
};

const NOINDEX = 'noindex, nofollow, noarchive, nosnippet';

function locked(message, status) {
  return new Response(message, {
    status,
    headers: {
      'WWW-Authenticate': 'Basic realm="Protected", charset="UTF-8"',
      'X-Robots-Tag': NOINDEX,
      'Cache-Control': 'no-store',
      'Content-Type': 'text/plain; charset=utf-8',
    },
  });
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export default function middleware(request) {
  const url = new URL(request.url);

  // Tell crawlers not to index anything, even before auth.
  if (url.pathname === '/robots.txt') {
    return new Response('User-agent: *\nDisallow: /\n', {
      headers: { 'Content-Type': 'text/plain', 'X-Robots-Tag': NOINDEX },
    });
  }

  const expected = process.env.SITE_PASSWORD;
  if (!expected) {
    // Fail closed: if the password isn't configured, nobody gets in.
    return locked('This site is locked.', 503);
  }

  const header = request.headers.get('authorization') || '';
  const [scheme, encoded] = header.split(' ');
  if (scheme === 'Basic' && encoded) {
    let decoded = '';
    try {
      decoded = atob(encoded);
    } catch {
      decoded = '';
    }
    const password = decoded.slice(decoded.indexOf(':') + 1);
    if (safeEqual(password, expected)) {
      return; // authorized: continue to the site
    }
  }

  return locked('Password required.', 401);
}
