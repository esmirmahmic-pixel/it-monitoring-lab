# Besplatni AI Chat Backend (Cloudflare Worker + Gemini API)

Ovaj Worker povezuje naš zero-cookie Chat Asistent sa **Google Gemini AI** modelom (`€0/mj.`, 100.000 besplatnih zahtjeva dnevno na Cloudflare Workers Free, bez čuvanja API ključa na GitHubu).

## Postavljanje u 3 minute
1. **Besplatni Gemini API ključ:**
   - Otvori https://aistudio.google.com/apikey → klikni **Create API Key** i kopiraj ključ (čuvaj ga privatno — NIKADA ga ne stavljaj u GitHub kod!).
2. **Besplatni Cloudflare Worker:**
   - Otvori https://dash.cloudflare.com/ → **Workers & Pages** → **Create** → **Create Worker** (npr. naziv `itlab-chat`) → klikni **Deploy**.
   - Klikni **Edit code**, obriši početni kod, nalijepi cijeli sadržaj fajla `worker/chat-worker.js` i klikni **Deploy**.
   - Idi na **Settings → Variables and Secrets → Add** → izaberi tip **Secret**, naziv **`GEMINI_API_KEY`**, zalijepi svoj ključ i klikni **Save / Deploy**.
3. **Povezivanje sa sajtom:**
   - Kopiraj javni URL svog Workera (npr. `https://itlab-chat.tvojeime.workers.dev`) i upiši ga u `AI_CHAT_ENDPOINT` u fajlu `app.js`.
   - Ako Worker ikad bude nedostupan, chat se automatski prebacuje na lokalni brzi fallback — sajt nikad ne puca!
