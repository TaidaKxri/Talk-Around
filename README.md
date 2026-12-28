# Talk-Around

Optional sign-in: set APP_URL (your Render address), then GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET, and/or FACEBOOK_APP_ID and FACEBOOK_APP_SECRET.
Redirect addresses: APP_URL/auth/google/callback and APP_URL/auth/facebook/callback. Privacy page: APP_URL/privacy.html


1. MongoDB Atlas: create a free cluster and a database user, allow network access for Render, copy the connection string (put `talkaround` as the database name).
2. Put this folder in a GitHub repository (files at the top level).
3. Render: New > Web Service > pick the repository. Build: `npm install`. Start: `npm start`.
4. Environment variables: MONGODB_URI, JWT_SECRET (long random text), NODE_ENV=production, OWNER_USERNAME (not a word like admin or owner), OWNER_EMAIL, OWNER_PASSWORD (12+ characters recommended).
5. Open the Render link and log in with the owner email and password. Words load on the first start.

Words: github.com/drkameleon/complete-hsk-vocabulary (MIT), definitions from CC-CEDICT (CC BY-SA 4.0).

AI Partner: add GEMINI_API_KEY in Render (from aistudio.google.com). Optional: GEMINI_MODEL, AI_DAILY_LIMIT (default 60 per learner).
