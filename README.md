# ApexLoad — CODM Digital Marketplace

Production-ready Call of Duty: Mobile (CODM) digital marketplace with a dark glassmorphic storefront, manual GCash/Maya checkout with proof-of-payment uploads, Google OAuth 2.0, persistent PostgreSQL storage, Cloudinary image storage, and a secure admin dashboard.

## Architecture

- **Frontend:** Responsive HTML, Tailwind CSS, and vanilla JavaScript (`public/index.html`)
- **Backend:** Node.js & Express (`server.js`) with Helmet, rate limiting, and `connect-pg-simple` persistent sessions
- **Database:** PostgreSQL (`db/schema.sql` & `db/seed.js`)
- **Auth:** Google OAuth 2.0 (customers) + bcrypt email/password auth + strict `requireAdmin` role middleware
- **Storage:** Cloudinary (product thumbnails & customer payment proof screenshots)
- **Hosting:** Render (`render.yaml` Blueprint included)

## 1. Create External Credentials

### Cloudinary (Persistent Images)
1. Create a free account at [cloudinary.com](https://cloudinary.com).
2. Copy **Cloud Name**, **API Key**, and **API Secret** from your Dashboard.

### Google OAuth 2.0
1. Open [Google Cloud Console](https://console.cloud.google.com/) → **APIs & Services → Credentials**.
2. Create an **OAuth 2.0 Client ID** (Web application).
3. Add Authorized Redirect URI:
   ```
   https://<your-render-service>.onrender.com/auth/google/callback
   ```
4. Copy **Client ID** and **Client Secret**.

## 2. Deploy to Render

1. Push this folder to a **GitHub** repository.
2. Log in to [Render](https://render.com) → **New → Blueprint** and select your repo (Render automatically reads `render.yaml` and creates both the Web Service and PostgreSQL database).
3. Fill in the environment variables marked `sync: false`:
   - `APP_URL`: `https://<your-render-service>.onrender.com`
   - `GOOGLE_CLIENT_ID`
   - `GOOGLE_CLIENT_SECRET`
   - `GOOGLE_CALLBACK_URL`: `https://<your-render-service>.onrender.com/auth/google/callback`
   - `CLOUDINARY_CLOUD_NAME`
   - `CLOUDINARY_API_KEY`
   - `CLOUDINARY_API_SECRET`
   - `ADMIN_EMAIL`: your private admin login email
   - `ADMIN_PASSWORD`: a strong unique password
   - `GCASH_ACCOUNT_NAME`, `GCASH_ACCOUNT_NUMBER`
   - `MAYA_ACCOUNT_NAME`, `MAYA_ACCOUNT_NUMBER`
4. Click **Apply**. Render automatically installs dependencies, runs `node db/seed.js` (creates tables, seeds admin account and starter products if empty), and launches `npm start`.

## Security Checklist

- Zero API keys or database credentials in `public/` frontend files.
- All prices and cart totals are recomputed server-side from PostgreSQL at checkout.
- Customer accounts created via Google OAuth or registration are forced to `role = 'customer'`.
- All `/api/admin/*` endpoints verify both an active session and `role === 'admin'`.
- Admin passwords are hashed with bcrypt (12 salt rounds).
