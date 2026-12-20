# Phone shortcuts (iPhone)

Your phone talks to the house's phone door: `house-mode.py` on port 8790, bound to sparky's
Tailscale address only. It is not on the Funnel, so only devices on your tailnet can reach it,
and every request needs the `X-House-Key` header (MODE_KEY from `/etc/house/house.env`).

| Shortcut | Request | JSON body |
|---|---|---|
| House Away | `POST http://<sparky-tailscale-ip>:8790/mode` | `mode` = `away`, `source` = `location` |
| House Home | `POST http://<sparky-tailscale-ip>:8790/mode` | `mode` = `home`, `source` = `location` |
| House Vacation | `POST http://<sparky-tailscale-ip>:8790/mode` | `mode` = `vacation`, `source` = `button` |
| House Unlock | `POST http://<sparky-tailscale-ip>:8790/unlock` | `mode` = `home` |
| House Clear vaccine | `POST http://<sparky-tailscale-ip>:8790/clear-vaccine` | JSON with no fields |
| House Status | `GET http://<sparky-tailscale-ip>:8790/mode` | none |

`<sparky-tailscale-ip>` is the output of `tailscale ip -4` on sparky. Use the IP: short MagicDNS
names depend on search domains, and DNS profiles such as NextDNS can take over DNS on iOS.

What the house answers (always JSON; Shortcuts shows only the body, never the status code):

- `{"mode": ..., "locked": ...}` on success. Home at night (22:30 to 06:30) becomes Night.
- `{"error": "house is locked", ...}` after a Falcon lockdown, until you run House Unlock.
- `{"error": "unauthorised"}` if the key is wrong.
- Every change is also announced by the house's own Telegram bot.

## 1. Tailscale on the phone

Install Tailscale from the App Store and sign in to the same tailnet as sparky. Then open the
Tailscale app > your profile picture (top right) > **VPN On Demand**: set **Wi-Fi** and
**Cellular** to **Always**. Never exclude your home Wi-Fi: the phone door is only on the tailnet,
so Arrive would fail at home. Only one VPN app can use On Demand at a time; connecting another
VPN switches Tailscale's off until you reconnect it by hand.

## 2. Build one shortcut, duplicate the rest

1. Shortcuts > **+**. Add **Get Contents of URL**. Type the URL as plain text.
2. Tap the arrow (Show More): Method **POST**. Headers > Add new header: key `X-House-Key`
   (no colon), value your MODE_KEY. No empty header rows. Request Body **JSON**: add Text
   fields `mode` and `source`.
3. Add **Show Notification** with **Contents of URL** as its body (not Show Alert, which pauses).
4. Name it `House Away`. Run it once by hand while the phone is unlocked and answer any
   permission prompt with **Always Allow**.
5. Long-press > **Duplicate** for each other row in the table; change only the URL path or the
   values. The key is copied with it.

## 3. Location automations

iOS 27 (automations are shortcuts with a trigger):

1. Open `House Away` > **Edit**. In the action library open the **Automation** category and tap
   **Leave**; it becomes the first step. Location: your home address; drag the circle to a
   sensible boundary. Time: Any.
2. Tap the info button (i) > **Privacy** > turn on **Allow Running When Locked**. If the trigger
   has a "Confirm Before Run" switch (tap the arrow beside it), turn it off.
3. Do the same for `House Home` with **Arrive**. Library > Automation: both switches on.

iOS 26: Shortcuts > **Automation** > **+** > **Leave** > home address > **Run Immediately** >
New blank automation > **Run Shortcut** `House Away`. Then **Arrive** > `House Home`.

Settings > Privacy & Security > Location Services > Shortcuts: **Always** if offered, Precise
Location on. A Focus that silences Shortcuts hides the result notification (the Telegram alert
still arrives).

## Keep the key on the phone

The MODE_KEY sits in these shortcuts in plain text and syncs through iCloud. Never share them by
iCloud link. That is otherwise fine: anyone holding your unlocked phone can already walk into
your house.
