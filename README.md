# My Notes (login app)
Express, PostgreSQL, bcrypt password hashing. Each user sees only their own notes.

Live URL: (add after deploying)

## Run locally
1. Create a free Postgres database at neon.com and copy the connection string.
2. Copy `.env.example` to `.env` and fill in both values.
3. `npm install`
4. `node --env-file=.env server.js`
5. Open http://localhost:3000

## Deploy on Render
1. New > Web Service, connect this repository, choose the Free plan.
2. Build command: `npm install`. Start command: `npm start`.
3. Environment variables: `DATABASE_URL`, `SESSION_SECRET`, `NODE_ENV=production`.

Tables are created automatically from `schema.sql`.
