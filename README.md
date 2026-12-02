# Tornadocode login and Discord project access

This package is a Node.js backend and Discord bot. It does not run on GitHub Pages. Deploy it as a long-running Node.js service, and keep the website on GitHub Pages if desired.

## Setup

1. Copy this folder into the project that will host the backend.
2. Use Node.js 20 or newer. Run `npm install`.
3. Copy `.env.example` to `.env` and set the URLs and Discord credentials. Never commit `.env`.
4. In the Discord Developer Portal, add `https://YOUR-BACKEND.example.com/api/discord/callback` as an OAuth2 redirect URL, enable the **Message Content Intent** for the bot, and invite it to the server with permission to view/send messages in the target channel.
5. Set the bot's channel ID to `1530140700958523467`. The person issuing grants must have **Manage Server** permission.
6. Run `npm start` and keep the process running.
7. Copy `auth-widget.js` and `auth-config.js` into the website. Set the API URL in `auth-config.js`, then add these lines before `</body>` on every page:

   ```html
   <script src="./auth-config.js"></script>
   <script src="./auth-widget.js" defer></script>
   ```

   On pages that should require project access, add `data-requires-project-access` to `<body>`. This is a user-interface gate only; protect actual project creation with the backend route/middleware.

## How it works

- Users register and sign in with email and password (minimum 12 characters).
- Each user links their own Discord account from the login widget. The link uses Discord OAuth and does not rely on changeable usernames.
- In the configured channel, a server moderator sends `!nadaj strona @user` (a real Discord mention). The bot grants project access to the linked web account.
- `POST /api/projects` is an example protected project-creation endpoint. It only creates a project record; adapt its body/storage to the project builder in the target application. Protect any other project-generation endpoints with `requireProjectAccess`.
- Sessions and accounts are stored in SQLite. Passwords are bcrypt-hashed; session cookies are HTTP-only and CSRF-protected.

The website's origin must exactly match `FRONTEND_ORIGIN`. Use HTTPS for both the website and backend in production. For browser cookie policies, serving the API on the same site/custom domain as the frontend is preferable.
