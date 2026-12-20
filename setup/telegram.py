#!/usr/bin/env python3
"""House alert bot helper. Reads TELEGRAM_BOT_TOKEN (and TELEGRAM_CHAT_ID) from /etc/house/house.env
and never prints the token.

  setup/telegram.py chat-id   who has messaged the bot: send it /start in Telegram first, then run
                              this in your own terminal and paste your chat id into house.env
  setup/telegram.py test      send one test message to TELEGRAM_CHAT_ID; prints ok or Telegram's error
"""
import json, os, sys, urllib.error, urllib.request

ENV_FILE = os.environ.get("HOUSE_ENV", "/etc/house/house.env")


def env():
    vals = {}
    with open(ENV_FILE) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


def call(token, method, body=None):
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}",
                                 json.dumps(body or {}).encode(),
                                 {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:          # Telegram's error text never contains the token
        try:
            return json.load(e)
        except ValueError:
            return {"ok": False, "description": f"HTTP {e.code}"}
    except Exception as e:                        # never print the URL: it holds the token
        return {"ok": False, "description": type(e).__name__}


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd not in ("chat-id", "test"):
        sys.exit(__doc__)
    e = env()
    token = e.get("TELEGRAM_BOT_TOKEN", "")
    if not token or token.startswith("PASTE"):
        sys.exit(f"TELEGRAM_BOT_TOKEN is not set in {ENV_FILE} yet.")
    me = call(token, "getMe")
    if not me.get("ok"):
        sys.exit(f"Telegram refused the token: {me.get('description')}")
    bot = "@" + me["result"].get("username", "?")

    if cmd == "chat-id":
        up = call(token, "getUpdates", {"allowed_updates": ["message"]})
        if not up.get("ok"):
            sys.exit(f"getUpdates failed: {up.get('description')}")
        chats = {}
        for u in up.get("result", []):
            c = (u.get("message") or {}).get("chat") or {}
            if c.get("type") == "private":
                chats[c["id"]] = c.get("username") or c.get("first_name") or "?"
        if not chats:
            sys.exit(f"No private messages to {bot} yet. Open {bot} in Telegram, send /start, "
                     "then run this again (Telegram keeps them for 24 h).")
        print(f"Private chats with {bot}:")
        for cid, who in chats.items():
            print(f"  {cid}   ({who})")
        print("Paste yours into TELEGRAM_CHAT_ID in /etc/house/house.env, then run setup/telegram.py test.")
        return

    chat = e.get("TELEGRAM_CHAT_ID", "")
    if not chat or chat.startswith("PASTE"):
        sys.exit("TELEGRAM_CHAT_ID is not set yet: run `setup/telegram.py chat-id` first.")
    r = call(token, "sendMessage", {"chat_id": chat, "text": "House alerts are connected. "
             "Mode changes, LOCKED and vaccine messages will arrive here.",
             "link_preview_options": {"is_disabled": True}})
    print(f"test message from {bot}: " + ("ok" if r.get("ok") else f"failed: {r.get('description')}"))
    sys.exit(0 if r.get("ok") else 1)


if __name__ == "__main__":
    main()
