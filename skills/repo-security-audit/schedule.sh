#!/usr/bin/env bash
# Run repo_audit.py every day for one repository.
#   schedule.sh install <repo> [HH:MM]   (default 16:00)
#   schedule.sh remove <repo>
#   schedule.sh list
# macOS uses launchd, Linux uses cron. Reports go to ~/.repo-audit/<name>/.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
prefix=repo-audit
agents="$HOME/Library/LaunchAgents"
usage() { sed -n '2,6p' "$0"; exit 2; }

xml() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

action=${1:-}
if [ "$action" = list ]; then
  if [ "$(uname)" = Darwin ]; then ls "$agents" 2>/dev/null | grep "^$prefix\." || echo "nothing scheduled"
  else crontab -l 2>/dev/null | grep "# $prefix:" || echo "nothing scheduled"; fi
  exit 0
fi
[ $# -ge 2 ] || usage

repo=$(cd "$2" && git rev-parse --show-toplevel)
name=$(basename "$repo" | tr -c 'A-Za-z0-9._\n-' '-')
label="$prefix.$name"
out="$HOME/.repo-audit/$name"

case "$action" in
  install)
    at=${3:-16:00}
    [[ "$at" =~ ^([01]?[0-9]|2[0-3]):[0-5][0-9]$ ]] || usage
    hour=$((10#${at%:*})) minute=$((10#${at#*:}))
    mkdir -p "$out"
    chmod 700 "$HOME/.repo-audit"
    python=$(command -v python3)
    if [ "$(uname)" = Darwin ]; then
      mkdir -p "$agents"
      plist="$agents/$label.plist"
      cat >"$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$(xml "$label")</string>
  <key>ProgramArguments</key><array>
    <string>$(xml "$python")</string>
    <string>$(xml "$here/repo_audit.py")</string>
    <string>$(xml "$repo")</string>
    <string>--report</string><string>$(xml "$out/latest.md")</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>$(xml "$PATH")</string>
    <key>REPO_AUDIT_TERMS</key><string>$(xml "${REPO_AUDIT_TERMS:-}")</string>
  </dict>
  <key>StartCalendarInterval</key><dict>
    <key>Hour</key><integer>$hour</integer><key>Minute</key><integer>$minute</integer>
  </dict>
  <key>StandardOutPath</key><string>$(xml "$out/run.log")</string>
  <key>StandardErrorPath</key><string>$(xml "$out/run.log")</string>
</dict></plist>
PLIST
      launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true
      launchctl bootstrap "gui/$(id -u)" "$plist"
    else
      line="$minute $hour * * * PATH='$PATH' REPO_AUDIT_TERMS='${REPO_AUDIT_TERMS:-}' '$python' '$here/repo_audit.py' '$repo' --report '$out/latest.md' >'$out/run.log' 2>&1 # $label:"
      { crontab -l 2>/dev/null | grep -vF "# $label:" || true; printf '%s\n' "$line"; } | crontab -
    fi
    echo "Scheduled $repo daily at $at. Report: $out/latest.md"
    ;;
  remove)
    if [ "$(uname)" = Darwin ]; then
      launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true
      rm -f "$agents/$label.plist"
    else
      { crontab -l 2>/dev/null | grep -vF "# $label:" || true; } | crontab -
    fi
    echo "Removed the schedule for $repo"
    ;;
  *) usage ;;
esac
