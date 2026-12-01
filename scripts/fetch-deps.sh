#!/usr/bin/env bash
# Fetch and pin the TF-M dependencies used by B01.
# Clones TF-M, tf-m-tests and tf-m-extras into build/deps at immutable refs.
# MCUboot (v2.4.0) and TF-PSA-Crypto (v1.1.1) are fetched by TF-M itself at
# configure time and pinned inside TF-M's config/config_base.cmake.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPS="$ROOT/build/deps"

# Pinned refs (ADR-001). The git tag for the "v2.3.1-LTS" line is TF-Mv2.3.1.
TFM_REPO="https://git.trustedfirmware.org/TF-M/trusted-firmware-m.git"
TFM_REF="TF-Mv2.3.1"
TFM_TESTS_REPO="https://git.trustedfirmware.org/TF-M/tf-m-tests.git"
TFM_TESTS_REF="TF-Mv2.3.1"
TFM_EXTRAS_REPO="https://git.trustedfirmware.org/TF-M/tf-m-extras.git"
TFM_EXTRAS_REF="2ac90aff6da35cde4a67f2d34076b1adf6ca9161"

clone_pinned() {
    local repo="$1" ref="$2" dest="$3"
    if [ ! -d "$dest/.git" ]; then
        echo "== cloning $repo -> $dest"
        git clone --filter=blob:none "$repo" "$dest"
    fi
    echo "== checking out $ref at $dest"
    git -C "$dest" fetch --depth 1 origin "$ref"
    # Dependency trees are generated; never carry local edits or half-applied
    # patches across runs (this also makes a restored CI cache safe).
    git -C "$dest" reset --hard
    git -C "$dest" clean -fdx
    git -C "$dest" checkout --detach "$ref"
}

mkdir -p "$DEPS"
clone_pinned "$TFM_REPO" "$TFM_REF" "$DEPS/tf-m"
clone_pinned "$TFM_TESTS_REPO" "$TFM_TESTS_REF" "$DEPS/tf-m-tests"
clone_pinned "$TFM_EXTRAS_REPO" "$TFM_EXTRAS_REF" "$DEPS/tf-m-extras"

# Apply local platform patches on top of the pinned TF-M (idempotent). The AN521
# FWU needs the Non-Secure alias for the NS slots; see
# docs/plans/b05-fwu-ns-blocker.md. Keep these over TF-M, never inside it.
PATCH_DIR="$ROOT/patches/tf-m"
if [ -d "$PATCH_DIR" ]; then
    for p in "$PATCH_DIR"/*.patch; do
        [ -e "$p" ] || continue
        if git -C "$DEPS/tf-m" apply --reverse --check "$p" >/dev/null 2>&1; then
            echo "== patch already applied: $(basename "$p")"
        else
            echo "== applying patch: $(basename "$p")"
            git -C "$DEPS/tf-m" apply --3way "$p"
        fi
    done
fi

echo "== pinned revisions =="
for d in tf-m tf-m-tests tf-m-extras; do
    printf '%-12s %s\n' "$d" "$(git -C "$DEPS/$d" rev-parse HEAD)"
done
