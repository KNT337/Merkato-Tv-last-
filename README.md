# Merkato TV Shopping | መርካቶ ቲቪ ገበያ

Bilingual (English & Amharic) Ethiopian TV home-shopping marketplace and QR commerce platform with an isolated, hardened Administration Control Center.

## Tech Stack
- **Backend**: Node.js, Express, SQLite (`better-sqlite3`), Zod, Helmet, Rate Limit, `otplib`
- **Frontend**: React 19, TypeScript, Tailwind CSS v4, Vite 8
- **Storefront Entry**: `/` (`index.html`, `src/App.tsx`)
- **Admin Portal Entry**: `/admin` & `/admin/*` (`admin.html`, `src/admin/AdminApp.tsx`)

## Running Locally
1. Copy `.env.example` to `.env` and configure secrets (`SESSION_SECRET`, `PHRASE_PEPPER`, optional `SETUP_TOKEN`).
2. Install dependencies: `npm install`
3. Start development server: `npm run dev` (serves storefront on `http://localhost:3000/` and Admin Portal on `http://localhost:3000/admin`)
4. Run security verification test suite: `npm test`
5. Build for production: `npm run build` then `npm start`

## Security & Admin Onboarding
- Direct `/admin/login` sign-in is disabled once the CEO account is claimed.
- **First Run**: Visit `/admin` to initialize the single CEO account (Login Password, separate Management Panel Password, personal Hidden-Door Access Phrase, and Authenticator App MFA).
- **Hidden-Door Access**: Active staff submit their personal access phrase inside the public Contact Us or Product Review form, then complete verification at `/admin`.
- **Two-Person Approval (Maker-Checker)**: Staff product & banner changes remain `pending` until reviewed and approved by a different controller in the Management Panel (`/admin/management`).
