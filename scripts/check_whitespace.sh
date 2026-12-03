#!/bin/sh
# Check committed changes as well as any working-tree changes.
set -eu

target_branch=${CI_MERGE_REQUEST_TARGET_BRANCH_NAME:-${CI_DEFAULT_BRANCH:-main}}
target_ref="refs/remotes/origin/$target_branch"

# A runner's shallow checkout may lack the target ref and the common ancestor.
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
    git fetch --no-tags --unshallow origin \
        "+refs/heads/$target_branch:$target_ref"
else
    git fetch --no-tags origin "+refs/heads/$target_branch:$target_ref"
fi

# Branch pipelines also need the whole feature diff, including a first push
# whose CI_COMMIT_BEFORE_SHA is all zeros.
if [ -n "${CI_MERGE_REQUEST_TARGET_BRANCH_NAME:-}" ] || \
    [ "${CI_COMMIT_BRANCH:-$target_branch}" != "$target_branch" ]; then
    base=$(git merge-base HEAD "$target_ref")
elif [ -n "${CI_COMMIT_BEFORE_SHA:-}" ] && \
    [ "$CI_COMMIT_BEFORE_SHA" != 0000000000000000000000000000000000000000 ]; then
    base=$CI_COMMIT_BEFORE_SHA
    if ! git cat-file -e "$base^{commit}" 2>/dev/null; then
        if ! git fetch --no-tags origin "$base" || \
            ! git cat-file -e "$base^{commit}" 2>/dev/null; then
            # A force-push may remove the old tip. Check the entire current
            # tree rather than skipping earlier commits in the new history.
            echo "Previous commit unavailable; checking all tracked content." >&2
            base=$(git hash-object -w -t tree /dev/null)
        fi
    fi
elif git rev-parse --verify HEAD^ >/dev/null 2>&1; then
    base=$(git rev-parse HEAD^)
else
    # The first commit has no parent; compare it with an empty tree.
    base=$(git hash-object -w -t tree /dev/null)
fi

git diff --check "$base" HEAD
git diff --check
