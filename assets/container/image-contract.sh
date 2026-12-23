#!/bin/sh
# image-contract.sh: verifies WinShield app container image contract.
#   --static : file, user, command, font, fcitx5 (GTK3+GTK4), keyring-pin, locale, manifest checks (end of docker build)
#   (default): static checks + runtime checks as tester under bundled 327-syscall seccomp (smoke-test)
set -u

fail=0
ok()  { printf 'PASS %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }
chk() { n="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }

chk "user tester uid/gid 1000"      test "$(id -u tester):$(id -g tester)" = "1000:1000"
chk "/home/tester owned by tester"  test "$(stat -c %U:%G /home/tester)" = "tester:tester"
chk "/run/winshield-p0-login owned" test "$(stat -c %U:%G /run/winshield-p0-login)" = "tester:tester"

for c in claude-desktop google-chrome dbus-run-session dbus-send gnome-keyring-daemon \
         secret-tool fcitx5 gsettings gio xdg-open xdg-mime update-desktop-database \
         mkfifo getent install mktemp pkill git curl unshare xwininfo; do
    chk "command $c" command -v "$c"
done
chk "chroot executable"             sh -c 'test -x /usr/sbin/chroot || command -v chroot >/dev/null 2>&1'
chk "claude-desktop real exe"       test -x /usr/lib/claude-desktop/claude-desktop
chk "BROWSER path /usr/bin/google-chrome" test -x /usr/bin/google-chrome
chk "fcitx5 gtk3 module"            sh -c 'ls /usr/lib/x86_64-linux-gnu/gtk-3.0/*/immodules/im-fcitx5.so'
chk "fcitx5 gtk4 module"            test -f /usr/lib/x86_64-linux-gnu/gtk-4.0/4.0.0/immodules/libim-fcitx5.so
chk "CJK font"                      sh -c 'fc-list :lang=zh-cn | grep -q .'
chk "fcitx5 system profile has keyboard-us and pinyin" \
    sh -c 'grep -qx "Name=keyboard-us" /etc/xdg/fcitx5/profile && grep -qx "Name=pinyin" /etc/xdg/fcitx5/profile'
chk "fcitx5 system hotkeys Control+Shift+space and F9" \
    sh -c 'grep -qx "0=Control+Shift+space" /etc/xdg/fcitx5/config && grep -qx "1=F9" /etc/xdg/fcitx5/config'
chk "claude:// handler"             sh -c 'grep -rlq "x-scheme-handler/claude" /usr/share/applications'
chk "machine-id present"            sh -c 'test -s /etc/machine-id || test -s /var/lib/dbus/machine-id'
chk "UTF-8 locale"                  sh -c 'test "$(locale charmap)" = "UTF-8"'
chk "DISPLAY env is :0"             test "${DISPLAY:-}" = ":0"
chk "Debian apt sources use HTTPS"  sh -c 'grep -q "https://deb.debian.org" /etc/apt/sources.list.d/debian.sources && ! grep -q "http://deb.debian.org" /etc/apt/sources.list.d/debian.sources'
chk "Google apt keyring pinned"     sh -c 'gpg --batch --show-keys --with-colons /usr/share/keyrings/google-chrome.gpg | awk -F: "\$1==\"pub\"{p=1} p&&\$1==\"fpr\"{print \$10;p=0}" | grep -qx "EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796"'
chk "Claude apt keyring pinned"     sh -c 'gpg --batch --show-keys --with-colons /usr/share/keyrings/claude-desktop.gpg | awk -F: "\$1==\"pub\"{p=1} p&&\$1==\"fpr\"{print \$10;p=0}" | grep -qx "31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE"'
chk "recipe manifest"               test -s /usr/share/winshield/manifest.txt

if [ "${1:-}" != "--static" ]; then
    chk "running as tester"         test "$(id -un)" = "tester"
    chk "X socket present"          sh -c 'ls /tmp/.X11-unix/X* | grep -q .'
    chk "user namespace + chroot"   unshare -Ur /usr/sbin/chroot / /bin/true
    chk "/dev/shm >= 512M"          sh -c 'test "$(df -m /dev/shm | awk "NR==2{print \$2}")" -ge 512'
fi

if [ "$fail" -eq 0 ]; then
    echo "CONTRACT-OK"
else
    echo "CONTRACT-FAILED"
fi
exit "$fail"
