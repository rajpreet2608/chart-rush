# Chart Rush: sign-in with email two-factor codes

Sign in with email and password, then enter a 6-digit code emailed to you. The game at `/game` is only served to signed-in players.

## Run it
```bash
npm install
cp .env.example .env     # then edit .env
npm start                # http://localhost:3000
```
With no `SMTP_HOST` set (development only), codes print in the terminal instead of being emailed.

## Send real email
Fill in `SMTP_*` and `MAIL_FROM` in `.env` with any SMTP provider (Resend, SendGrid, Mailgun, Postmark, a Gmail app password). The sender domain must be verified with the provider or messages land in spam.

## Go live checklist
1. `NODE_ENV=production`, plus a 32+ character `CODE_SECRET` (the server refuses to start without it).
2. Serve over HTTPS only. Behind a proxy or host that terminates HTTPS, set `TRUST_PROXY=1`. Session cookies are `Secure` in production.
3. Back up `data/app.db` (SQLite, holds accounts and sessions).
4. Keep `.env` out of git.

## How it works
- Passwords: bcrypt (cost 12), 10–72 characters.
- Codes: 6 digits from a secure random source, stored only as an HMAC, valid 10 minutes, 5 wrong tries, 3 resends, 30 s between sends. Using a code deletes it.
- Sessions: random 256-bit token in an HttpOnly, SameSite=Lax cookie; only its hash is stored.
- Wrong email and wrong password give the same error, with equal timing.
- Rate limits per IP on every auth route; cross-site POSTs are rejected by an Origin check; strict security headers via helmet.

## Not included yet
Password reset, changing email, "remember this device", and an authenticator-app option. The sign-up screen also reveals whether an email is already registered, which is a common trade-off for clearer messages.

## Deploy on Render (almost automatic)
1. Create a free Resend account (resend.com) and make an API key. Without your own domain, Resend only delivers to your own email address, which is enough for testing.
2. Put this folder in a new GitHub repository.
3. On render.com choose New → Blueprint, pick the repository, and paste the Resend API key when asked for `SMTP_PASS`.
4. Render builds it and gives you a public link. Open it, create an account, and the code arrives by email.

Free Render services sleep when idle and lose the SQLite file on restart, so accounts can disappear. For lasting accounts, add a paid persistent disk and set `DATA_DIR` to its mount path.
