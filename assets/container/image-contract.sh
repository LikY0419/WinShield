#!/bin/sh
# WinShield container image contract verifier
# Run at the end of Dockerfile.app build AND inside smoke-test.ps1.
set -eu

fail() {
    echo "IMAGE_CONTRACT_FAIL: $1" >&2
    exit 1
}

# 1) Non-root desktop user tester (uid/gid 1000) and directory ownership
uid="$(id -u tester 2>/dev/null || true)"
gid="$(id -g tester 2>/dev/null || true)"
[ "$uid" = "1000" ] || fail "tester uid expected 1000, got '$uid'"
[ "$gid" = "1000" ] || fail "tester gid expected 1000, got '$gid'"

[ -d /home/tester ] || fail "/home/tester directory missing"
home_owner="$(stat -c '%u:%g' /home/tester)"
[ "$home_owner" = "1000:1000" ] || fail "/home/tester ownership expected 1000:1000, got '$home_owner'"

[ -d /run/winshield-p0-login ] || fail "/run/winshield-p0-login directory missing"
run_owner="$(stat -c '%u:%g' /run/winshield-p0-login)"
[ "$run_owner" = "1000:1000" ] || fail "/run/winshield-p0-login ownership expected 1000:1000, got '$run_owner'"

# 2) Required runtime executables
for bin in \
    google-chrome \
    claude-desktop \
    dbus-run-session \
    dbus-send \
    gnome-keyring-daemon \
    fcitx5 \
    mkfifo \
    unshare \
    curl \
    secret-tool
do
    command -v "$bin" >/dev/null 2>&1 || fail "Required executable not found in PATH: $bin"
done
[ -x /usr/sbin/chroot ] || command -v chroot >/dev/null 2>&1 || fail "chroot executable missing"

# 3) X11 runtime libraries and DISPLAY default
[ "${DISPLAY:-}" = ":0" ] || fail "DISPLAY env expected ':0', got '${DISPLAY:-}'"
ldconfig -p | grep -q 'libX11\.so\.6' || fail "libX11.so.6 missing from dynamic linker cache"
ldconfig -p | grep -q 'libgtk-3\.so\.0' || fail "libgtk-3.so.0 missing from dynamic linker cache"

# 4) Chinese CJK fonts
zh_fonts="$(fc-list :lang=zh family 2>/dev/null | head -n 1 || true)"
[ -n "$zh_fonts" ] || fail "No Chinese CJK font found via fc-list :lang=zh"

# 5) Pinned apt signing key fingerprints
google_fpr="$(gpg --batch --show-keys --with-colons /usr/share/keyrings/google-chrome.gpg 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
[ "$google_fpr" = "EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796" ] || fail "Google apt keyring fingerprint mismatch: '$google_fpr'"

claude_fpr="$(gpg --batch --show-keys --with-colons /usr/share/keyrings/claude-desktop-archive-keyring.asc 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
[ "$claude_fpr" = "31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE" ] || fail "Anthropic apt keyring fingerprint mismatch: '$claude_fpr'"

# 6) Print exact installed versions for manifest / OCI label stamping
ver_claude="$(dpkg-query -W -f='${Version}' claude-desktop 2>/dev/null || true)"
ver_chrome="$(dpkg-query -W -f='${Version}' google-chrome-stable 2>/dev/null || true)"
ver_fcitx5="$(dpkg-query -W -f='${Version}' fcitx5 2>/dev/null || true)"
ver_keyring="$(dpkg-query -W -f='${Version}' gnome-keyring 2>/dev/null || true)"
[ -n "$ver_claude" ] || fail "claude-desktop package version missing"
[ -n "$ver_chrome" ] || fail "google-chrome-stable package version missing"

echo "PKG_CLAUDE_DESKTOP=$ver_claude"
echo "PKG_GOOGLE_CHROME=$ver_chrome"
echo "PKG_FCITX5=$ver_fcitx5"
echo "PKG_GNOME_KEYRING=$ver_keyring"
echo "ZH_FONT_SAMPLE=$zh_fonts"
echo "IMAGE_CONTRACT_OK=True"
