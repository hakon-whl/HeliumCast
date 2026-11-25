#!/usr/bin/env bash
set -euo pipefail

systemctl --user disable --now helium-cast.service 2>/dev/null || true
rm -f "${HOME}/.config/systemd/user/helium-cast.service"
rm -f "${HOME}/.local/bin/helium-cast"
systemctl --user daemon-reload 2>/dev/null || true

echo "Removed helium-cast service and CLI."
echo "Note: Remove ${HOME}/.local/share/helium-cast manually if you want to delete the source files."
