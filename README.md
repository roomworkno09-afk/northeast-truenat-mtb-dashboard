# Molbio Northeast Private Analytics Portal

A private username/password portal protecting the Northeast Truenat Monthly Test Report dashboard.

## Security model
- No public account registration.
- Only an administrator can create employee accounts.
- Passwords are stored as bcrypt hashes (never plaintext).
- Login attempts are rate-limited.
- Session cookies are HttpOnly, SameSite=Strict, and Secure in production.
- All dashboard pages are served only after authentication.
- Admin-only endpoints manage employee accounts.
- Uploaded CSV/XLSX analysis remains in the user's browser; this starter does not upload test records to the server.

## Local setup
Requires Node.js 20+.

```bash
npm install
```

Set environment variables (do not commit real secrets):
- `SESSION_SECRET`: long random secret (32+ characters)
- `ADMIN_USERNAME`: initial administrator username
- `ADMIN_PASSWORD`: unique password of at least 12 characters
- `NODE_ENV=development` for local HTTP, `production` behind HTTPS
- `DATA_DIR`: persistent directory for SQLite database and sessions

Then run:

```bash
npm start
```

Open `http://localhost:3000/login`. The initial admin is created once if the username does not already exist.

## Employee management API
Authenticate as admin, then:
- `GET /api/users` — list employee accounts
- `POST /api/users` JSON `{ "username": "employee01", "password": "a-long-unique-password", "role": "employee" }`
- `PATCH /api/users/:id` JSON `{ "active": false }` to disable an account
- `PATCH /api/users/:id` JSON `{ "password": "a-new-long-password" }` to reset a password

These endpoints are intentionally administrator-only. Use a secure admin interface or an authenticated API client to manage accounts.

## Deployment
Deploy as a Node web service on a host that supports persistent storage (for example Render, Railway, or a company-managed server).
1. Push this project to a private Git repository approved by Molbio IT.
2. Create a Node web service with `npm install` and `npm start`.
3. Configure all environment variables in the hosting dashboard. Never add real credentials to Git.
4. Attach persistent storage and set `DATA_DIR` to its mounted path; otherwise users and sessions may be lost on redeploy.
5. Enforce HTTPS. Set `NODE_ENV=production`.
6. Restrict repository and hosting access to authorized administrators.
7. Have Molbio IT/security review the deployment, backups, retention, and data-handling requirements before uploading real dashboard data.

## Important
This is a deployable starter, not a live hosted website. No username or password has been created for you, and the portal is not online until deployed and configured. Do not use sample credentials or put employee passwords in source files.
