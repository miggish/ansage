#!/usr/bin/env bash
set -euo pipefail
tag="$GITHUB_REF_NAME"
test "$(gh api "repos/$GITHUB_REPOSITORY/commits/$tag" --jq .sha)" = "$GITHUB_SHA"
flags=()
if [[ "$tag" == *-rc.* ]]; then
  flags+=(--prerelease --latest=false)
fi
gh release create --verify-tag --repo "$GITHUB_REPOSITORY" "$tag" \
  --title "ansage $tag" --generate-notes "${flags[@]}" out/*
