#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="${HOME}/.local/share/helium-cast"

mkdir -p "${HOME}/.local/bin" "${HOME}/.config/systemd/user"

if [[ "$REPO_DIR" != "$TARGET_DIR" ]]; then
  mkdir -p "$TARGET_DIR"
  cp -r "$REPO_DIR/cast_daemon.py" "$REPO_DIR/ui.html" "$REPO_DIR/sync.html" "$REPO_DIR/extension" "$TARGET_DIR/"
fi

chmod +x "$TARGET_DIR/cast_daemon.py"
install -m 0755 "$REPO_DIR/bin/helium-cast" "${HOME}/.local/bin/helium-cast"
install -m 0644 "$REPO_DIR/systemd/helium-cast.service" "${HOME}/.config/systemd/user/helium-cast.service"

systemctl --user daemon-reload
systemctl --user enable --now helium-cast.service

echo "Installed and started helium-cast.service."
echo "Web UI:        http://127.0.0.1:18475/"
echo "Extension dir: $TARGET_DIR/extension (load unpacked in helium://extensions)"
