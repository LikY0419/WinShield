#!/bin/sh
# pin-key.sh <key-file> <expected-primary-fpr> <out.gpg>
# Imports key-file into an isolated GNUPGHOME, verifies the exact primary key fingerprint,
# and exports ONLY that primary key (and its subkeys) to out.gpg.
set -eu

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <key-file> <expected-primary-fpr> <out.gpg>" >&2
    exit 2
fi

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT

gpg --batch --quiet --import "$1"
if ! gpg --batch --with-colons --list-keys \
    | awk -F: '$1=="pub"{p=1} p&&$1=="fpr"{print $10; p=0}' \
    | grep -qx "$2"; then
    echo "signing key fingerprint mismatch: $1 (expected $2)" >&2
    exit 1
fi

gpg --batch --yes --export --output "$3" "$2"
test -s "$3"
chmod 0644 "$3"
