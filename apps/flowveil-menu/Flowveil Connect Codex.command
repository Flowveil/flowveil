#!/bin/zsh -f
# Licensed under the Apache License, Version 2.0.
# Start the normal interactive review in the same directory as the status check.
cd "$HOME" || exit 1
for cli in /opt/homebrew/bin/codex /usr/local/bin/codex /Applications/Codex.app/Contents/Resources/codex; do
  if [[ -x "$cli" ]]; then
    export PATH="${cli:h}:$PATH"
    exec "$cli" --no-alt-screen
  fi
done
echo 'Open Codex and review Flowveil in Settings → Hooks.'
