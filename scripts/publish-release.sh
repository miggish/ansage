#!/usr/bin/env bash
set -euo pipefail
tag="$GITHUB_REF_NAME"
test "$(gh api "repos/$GITHUB_REPOSITORY/commits/$tag" --jq .sha)" = "$GITHUB_SHA"
flags=()
if [[ "$tag" == *-rc.* ]]; then
  flags+=(--prerelease --latest=false)
fi
# Written notes go above the generated list. A candidate has those of its
# release.
notes="$(dirname "${BASH_SOURCE[0]}")/../.github/release-notes/${tag%-rc.*}.md"
if [[ -f "$notes" ]]; then
  flags+=(--notes-file "$notes")
fi
gh release create --verify-tag --repo "$GITHUB_REPOSITORY" "$tag" \
  --title "ansage $tag" --generate-notes "${flags[@]}" out/*
