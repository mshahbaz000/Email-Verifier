/**
 * Email Verifier - Cloudflare Worker
 * SMTP + MX + Syntax + Disposable + Role check
 * Deploy at: workers.cloudflare.com
 */

import { connect } from 'cloudflare:sockets';

// ─── CORS Headers ───────────────────────────────────────────────
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Content-Type': 'application/json',
};

// ─── Disposable Domains ─────────────────────────────────────────
const DISPOSABLE = new Set([
  'mailinator.com','tempmail.com','guerrillamail.com','throwam.com',
  'yopmail.com','trashmail.com','fakeinbox.com','sharklasers.com',
  'grr.la','spam4.me','temp-mail.org','dispostable.com','maildrop.cc',
  'getairmail.com','trashmail.io','emailondeck.com','10minutemail.com',
  'minutemail.com','throwaway.email','getnada.com','spamgourmet.com',
  'mailnull.com','discard.email','filzmail.com','0-mail.com',
  'coieo.com','teleworm.us','einrot.com','trashmail.me','trashmail.at',
  'trashmail.net','trashmail.org','spamgob.com','discard.cf',
  'guerrillamailblock.com','spam.la','binkmail.com','devnullmail.com',
]);

// ─── Personal Domains ───────────────────────────────────────────
const PERSONAL = new Set([
  'gmail.com','yahoo.com','hotmail.com','outlook.com','icloud.com',
  'live.com','aol.com','protonmail.com','mail.com','ymail.com',
  'me.com','mac.com','msn.com','yahoo.co.uk','yahoo.co.in',
  'rediffmail.com','zoho.com','fastmail.com','tutanota.com',
  'pm.me','proton.me','googlemail.com','yahoo.ca','yahoo.com.au',
  'hotmail.co.uk','hotmail.ca','live.co.uk','windowslive.com',
]);

// ─── Role-based prefixes ────────────────────────────────────────
const ROLE = new Set([
  'info','admin','support','sales','contact','help','noreply',
  'no-reply','webmaster','postmaster','abuse','security','billing',
  'accounts','enquiries','enquiry','hello','team','office','hr',
  'marketing','press','media','legal','finance','feedback','jobs',
]);

// ─── Syntax Check ───────────────────────────────────────────────
function checkSyntax(email) {
  if (!email || email.length > 254) return { ok: false, reason: 'Email too long or empty' };
  const re = /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$/;
  if (!re.test(email)) return { ok: false, reason: 'Invalid email format' };
  const [local, domain] = email.split('@');
  if (local.length > 64) return { ok: false, reason: 'Local part too long' };
  if (local.startsWith('.') || local.endsWith('.')) return { ok: false, reason: 'Dot at start/end' };
  if (/\.{2,}/.test(email)) return { ok: false, reason: 'Consecutive dots' };
  const tld = domain.split('.').pop();
  if (tld.length < 2 || tld.length > 10) return { ok: false, reason: 'Invalid TLD' };
  return { ok: true };
}

// ─── MX Lookup ──────────────────────────────────────────────────
async function getMX(domain) {
  try {
    const res = await fetch(
      `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=MX`,
      { headers: { 'Accept': 'application/dns-json' } }
    );
    const data = await res.json();
    if (!data.Answer || data.Answer.length === 0) return null;
    const records = data.Answer
      .filter(r => r.type === 15)
      .map(r => {
        const parts = r.data.trim().split(/\s+/);
        return { priority: parseInt(parts[0]), host: parts[1].replace(/\.$/, '') };
      })
      .sort((a, b) => a.priority - b.priority);
    return records.length > 0 ? records[0].host : null;
  } catch {
    return null;
  }
}

// ─── SMTP Verify ────────────────────────────────────────────────
async function smtpVerify(email, mxHost) {
  const timeout = 8000;
  let socket;

  try {
    socket = connect({ hostname: mxHost, port: 25 });

    const writer = socket.writable.getWriter();
    const reader = socket.readable.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Read with timeout
    const readResponse = () => new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timeout')), timeout);
      const read = async () => {
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) { clearTimeout(timer); resolve(buffer.trim()); return; }
            buffer += decoder.decode(value);
            // Multi-line response ends when line doesn't have dash after code
            const lines = buffer.split('\n');
            const lastLine = lines[lines.length - 2] || '';
            if (lastLine.length >= 4 && lastLine[3] === ' ') {
              clearTimeout(timer);
              const response = buffer.trim();
              buffer = '';
              resolve(response);
              return;
            }
          }
        } catch(e) { clearTimeout(timer); reject(e); }
      };
      read();
    });

    const send = async (cmd) => {
      await writer.write(new TextEncoder().encode(cmd + '\r\n'));
      return await readResponse();
    };

    // Banner
    const banner = await readResponse();
    if (!banner.startsWith('2')) return { status: 'unknown', reason: 'SMTP server refused connection' };

    // EHLO
    const ehlo = await send('EHLO emailverifier.check');
    if (!ehlo.startsWith('2')) {
      // Try HELO fallback
      const helo = await send('HELO emailverifier.check');
      if (!helo.startsWith('2')) return { status: 'unknown', reason: 'EHLO/HELO failed' };
    }

    // MAIL FROM (use empty/generic sender)
    const from = await send('MAIL FROM:<verify@emailverifier.check>');
    if (!from.startsWith('2')) return { status: 'unknown', reason: 'MAIL FROM rejected' };

    // RCPT TO — this is the key check
    const rcpt = await send(`RCPT TO:<${email}>`);

    // Quit cleanly
    try { await send('QUIT'); } catch {}
    try { socket.close(); } catch {}

    const code = parseInt(rcpt.substring(0, 3));

    if (code >= 200 && code < 300) return { status: 'valid', reason: 'SMTP verified ✓' };
    if (code === 550 || code === 551 || code === 553) return { status: 'invalid', reason: `Mailbox does not exist (${code})` };
    if (code === 552 || code === 554) return { status: 'invalid', reason: `Mailbox rejected (${code})` };
    if (code === 450 || code === 451 || code === 452) return { status: 'risky', reason: `Temporary issue (${code}) — try again` };
    if (code >= 400 && code < 500) return { status: 'risky', reason: `Server busy (${code})` };

    return { status: 'unknown', reason: `Unexpected code: ${code}` };

  } catch (e) {
    try { socket?.close(); } catch {}
    if (e.message === 'Timeout') return { status: 'risky', reason: 'SMTP timeout — may be catch-all' };
    return { status: 'risky', reason: 'Could not connect to mail server' };
  }
}

// ─── Main Verify Function ────────────────────────────────────────
async function verifyEmail(email) {
  email = email.trim().toLowerCase();

  // 1. Syntax
  const syn = checkSyntax(email);
  if (!syn.ok) return { email, status: 'invalid', checks: { syntax: false }, reason: syn.reason };

  const [local, domain] = email.split('@');
  const localBase = local.split('+')[0].split('.')[0];

  // 2. Disposable
  if (DISPOSABLE.has(domain)) return { email, status: 'invalid', checks: { syntax: true, disposable: true }, reason: 'Disposable/temporary email' };

  // 3. Role-based
  const isRole = ROLE.has(localBase);

  // 4. Personal
  const isPersonal = PERSONAL.has(domain);

  // 5. MX Lookup
  const mxHost = await getMX(domain);
  if (!mxHost) return {
    email, status: 'invalid',
    checks: { syntax: true, disposable: false, mx: false },
    reason: 'No mail server found for domain'
  };

  // 6. SMTP Verify
  const smtp = await smtpVerify(email, mxHost);

  // Final status
  let finalStatus = smtp.status;
  let finalReason = smtp.reason;

  if (smtp.status === 'valid') {
    if (isRole) { finalStatus = 'risky'; finalReason = 'Valid but role-based (info/admin/etc)'; }
    else if (isPersonal) { finalStatus = 'personal'; finalReason = 'Valid personal email (not B2B)'; }
  }

  return {
    email,
    status: finalStatus,
    reason: finalReason,
    checks: {
      syntax: true,
      disposable: false,
      mx: true,
      smtp: smtp.status,
      role: isRole,
      personal: isPersonal,
    },
    mxHost,
  };
}

// ─── Worker Handler ──────────────────────────────────────────────
export default {
  async fetch(request, env) {
    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: CORS });
    }

    // Only POST /verify
    const url = new URL(request.url);

    if (request.method === 'POST' && url.pathname === '/verify') {
      try {
        const body = await request.json();
        const email = body.email;

        if (!email || typeof email !== 'string') {
          return new Response(
            JSON.stringify({ error: 'Email field required' }),
            { status: 400, headers: CORS }
          );
        }

        const result = await verifyEmail(email);
        return new Response(JSON.stringify(result), { headers: CORS });

      } catch (e) {
        return new Response(
          JSON.stringify({ error: 'Invalid request: ' + e.message }),
          { status: 400, headers: CORS }
        );
      }
    }

    // Health check
    if (url.pathname === '/') {
      return new Response(
        JSON.stringify({ status: 'ok', service: 'Email Verifier API', version: '1.0' }),
        { headers: CORS }
      );
    }

    return new Response(JSON.stringify({ error: 'Not found' }), { status: 404, headers: CORS });
  }
};
