#!/bin/bash
set -eu
SASQUATCH_COMMIT=bd864a1b037bf57ca7d64a292a60ba0d6459611f
SQUASHFS43_SHA256=0d605512437b1eb800b4736791559295ee5f60177e102e4d4ccd0ee241a5f3f6
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
git clone --quiet --no-checkout https://github.com/devttys0/sasquatch "$work/sasquatch"
cd "$work/sasquatch"
git -c advice.detachedHead=false checkout --quiet "$SASQUATCH_COMMIT"
[ "$(git rev-parse HEAD)" = "$SASQUATCH_COMMIT" ]
wget -q -O squashfs4.3.tar.gz https://downloads.sourceforge.net/project/squashfs/squashfs/squashfs4.3/squashfs4.3.tar.gz
echo "$SQUASHFS43_SHA256  squashfs4.3.tar.gz" | sha256sum -c -
sed -i 's/ -Werror//g' patches/patch0.txt
EXTRA_CFLAGS="-fcommon -Wno-error" ./build.sh
command -v sasquatch
