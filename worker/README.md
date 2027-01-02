# House of Games: push notification Worker (Cloudflare, free)

Sends a phone notification when a friend messages you, invites you to a room or sends a friend request.
Firebase stays on the free Spark plan. No card is needed for Cloudflare's free plan.

## Set up (about 15 minutes, all in the browser)

1. Make a free account at https://dash.cloudflare.com/sign-up
2. **Workers & Pages -> Create -> Create Worker.** Name it `hog-push`, press **Deploy**.
3. Press **Edit code**, delete everything, paste the whole of `worker.js`, press **Deploy**.
4. **Storage & Databases -> KV -> Create a namespace**, name it `hog-push-kv`.
5. Open your Worker -> **Settings -> Bindings -> Add -> KV namespace**. Variable name must be exactly `PUSH_KV`. Choose `hog-push-kv`. Save.
6. Worker -> **Settings -> Variables and Secrets -> Add**:
   - `VAPID_PUBLIC`  (type: Text)   value from the keys file
   - `VAPID_SUBJECT` (type: Text)   `mailto:gappagames147@gmail.com`
   - `VAPID_PRIVATE` (type: **Secret**)  value from the keys file
   Press **Deploy** when asked.
7. Copy the Worker address (looks like `https://hog-push.yourname.workers.dev`). Open it in a browser: it must show `{"ok":true}`.
8. In `push.js`, set `PUSH_URL` to that address and upload `push.js` again (or send the address to Claude).

The `VAPID_PRIVATE` value is a secret. Do not put it in GitHub or share it. To make new keys, ask Claude.

## How it stays safe
- Each request carries the player's Firebase login token, which the Worker checks.
- For a message or invite the Worker asks Firestore, as that player, whether the two are friends, so your Firestore rules decide.
- Push addresses are accepted only from the real browser push services.
- Only `https://shivkishraddha147-wq.github.io` can call it.

## Free limits (check Cloudflare for current numbers)
Workers: about 100,000 requests a day. KV: about 100,000 reads and 1,000 writes a day. Writes happen only when a phone turns notifications on, so this is plenty for ~100 players.


## Welcome email (optional)

New accounts get one welcome email, sent through a Google Apps Script web app (free, about 100 mails a day from a normal Gmail).

1. Open script.google.com signed in as the sending Gmail, make a new project and paste `welcome-mail.gs`.
2. Project Settings > Script properties > add `MAIL_SECRET` with a long random text.
3. Deploy > New deployment > type Web app > Execute as Me > Who has access: Anyone. Authorize when asked. Copy the Web app URL.
4. In the Worker: Settings > Variables and Secrets add `MAIL_URL` (Text, the Web app URL) and `MAIL_SECRET` (Secret, the same text as step 2). Deploy.

Until both are set, the Worker quietly skips the welcome email.


## Daily reminders (optional, needs one extra setting)
The Worker can send one friendly reminder a day ("Badam Sat is waiting for you"): at 7 pm local time if the player has not played that day, and a gentle nudge at 1 pm after 3 quiet days. It stops after 3 weeks of silence.
1. Worker -> **Settings -> Trigger Events -> Add -> Cron Trigger**, value `*/10 * * * *` (every 10 minutes). Save.
2. Redeploy `worker.js`. Nothing else to set. Players switch it off with the Notifications toggle in Settings.
The Worker stores only the player's time zone, favourite game name and last-play time (in KV, key `p:<uid>`).
