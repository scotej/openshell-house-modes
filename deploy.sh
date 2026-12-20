#!/usr/bin/env bash
# Copy the code into /opt/house and install the user services. No sudo
# (setup/root-setup.sh made /opt/house and /var/lib/house yours).
# Usage: ./deploy.sh            copy files, reload units
#        ./deploy.sh restart    also restart every house service that is running
set -euo pipefail
cd "$(dirname "$0")"
install -m 755 bin/*.py /opt/house/bin/
# The bridge's one third-party library (airtouch2: MIT, pure Python, pinned) lives in its own venv.
[ -x /opt/house/venv/bin/python3 ] || python3 -m venv /opt/house/venv
/opt/house/venv/bin/pip install -q -r requirements.txt
# house-mode loads a mode's preset only when the mode changes: say so if one changed.
changed=$(for f in presets/*.yaml; do cmp -s "$f" "/opt/house/presets/${f#presets/}" || echo "${f#presets/}"; done)
install -m 644 presets/*.yaml /opt/house/presets/
# The whole of /opt/house/replay is uploaded into each replay sandbox: install exactly these.
rm -rf /opt/house/replay && mkdir -p /opt/house/replay
install -m 644 replay/replay.py replay/api.md replay/replay-policy.yaml /opt/house/replay/
# The agent reads its skill from the sandbox, not from here: keep the deployed copy only to say
# when it changed (the note at the end).
skill_changed=$(cmp -s skill/house/SKILL.md /opt/house/skill/SKILL.md || echo yes)
mkdir -p /opt/house/skill
install -m 644 skill/house/SKILL.md /opt/house/skill/
if pgrep -f /opt/house/bin/immune.py >/dev/null; then
  echo "note: an immune run is in progress; house-mode restarts leave it running (KillMode=process)"
fi
mkdir -p ~/.config/systemd/user
install -m 644 systemd/*.service systemd/*.timer ~/.config/systemd/user/
systemctl --user daemon-reload
if [ "${1:-}" = restart ]; then
  for u in systemd/*.service; do
    u=$(basename "$u")
    systemctl --user is-active --quiet "$u" && systemctl --user restart "$u" && echo "restarted $u"
  done
fi
echo "deployed to /opt/house"
if [ -n "$changed" ]; then
  echo "note: changed presets: $(echo $changed). OpenShell still has the old version of the current"
  echo "      mode until the mode changes: re-apply it (Falcon door POST /reapply, as tests/step3b-mail.sh"
  echo "      does; demo/reset-take.sh does it too) or switch modes from the phone."
fi
if [ -n "$skill_changed" ]; then
  echo "note: skill/house/SKILL.md changed since the last deploy. The agent still has the old one"
  echo "      until you upload it: openshell sandbox upload sparky skill/house /sandbox/.openclaw/workspace/skills/"
fi
