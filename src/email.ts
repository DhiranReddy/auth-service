// Sends via Resend's HTTP API when RESEND_API_KEY is set; otherwise logs the email (local dev).
export const sentEmails: { to: string; subject: string; html: string }[] = []; // read by tests

export async function sendEmail(to: string, subject: string, html: string) {
  const key = process.env.RESEND_API_KEY;
  if (!key) {
    if (process.env.NODE_ENV === 'test') sentEmails.push({ to, subject, html });
    else console.log(`[email] to=${to} subject="${subject}"\n${html}\n`);
    return;
  }
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: process.env.EMAIL_FROM ?? 'Auth <onboarding@resend.dev>', to, subject, html }),
  });
  if (!res.ok) console.error(`[email] send failed ${res.status}: ${await res.text()}`);
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export const verifyEmailHtml = (link: string, project: string) =>
  `<p>Confirm your email for <b>${esc(project)}</b>:</p><p><a href="${esc(link)}">Verify email</a></p><p>This link expires in 24 hours.</p>`;

export const resetEmailHtml = (link: string, project: string) =>
  `<p>Someone asked to reset your password for <b>${esc(project)}</b>.</p><p><a href="${esc(link)}">Reset password</a></p><p>This link expires in 1 hour. If this wasn't you, ignore this email.</p>`;

export { esc };
