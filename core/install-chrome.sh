#!/bin/bash
set -eu
# Active primary key published at https://www.google.com/linuxrepositories/
fingerprint=EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
wget -q -O "$work/google.asc" https://dl.google.com/linux/linux_signing_key.pub
gpg --batch --homedir "$work" --import "$work/google.asc"
gpg --batch --homedir "$work" --export "$fingerprint" > "$work/google.gpg"
test -s "$work/google.gpg"
install -m 0644 "$work/google.gpg" /usr/share/keyrings/google-chrome.gpg
printf '%s\n' 'deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] https://dl.google.com/linux/chrome/deb/ stable main' > /etc/apt/sources.list.d/google-chrome.list
apt-get update --error-on=any
apt-get install -y google-chrome-stable
