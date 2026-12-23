#!/bin/sh
export GTK_USE_PORTAL=0
export BROWSER=/usr/bin/google-chrome
export GTK_IM_MODULE=fcitx
export QT_IM_MODULE=fcitx
export XMODIFIERS=@im=fcitx
set -eu
export HOME=/home/tester
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
export XDG_CURRENT_DESKTOP=GNOME
export GSETTINGS_BACKEND=keyfile
export XDG_RUNTIME_DIR="$(mktemp -d /tmp/p0-login-runtime.XXXXXXXX)"
chmod 0700 "$XDG_RUNTIME_DIR"
export GNOME_KEYRING_CONTROL="$XDG_RUNTIME_DIR/keyring"
install -d -m 0700 "$GNOME_KEYRING_CONTROL" "$XDG_CONFIG_HOME/glib-2.0"
export http_proxy=http://ws-p0-proxy:8119 https_proxy=http://ws-p0-proxy:8119
export HTTP_PROXY="$http_proxy" HTTPS_PROXY="$https_proxy"
export no_proxy=localhost,127.0.0.1,::1 NO_PROXY=localhost,127.0.0.1,::1
if test ! -f "$XDG_CONFIG_HOME/glib-2.0/settings/keyfile"; then
    install -d -m 0700 "$XDG_CONFIG_HOME/glib-2.0/settings"
    cat >"$XDG_CONFIG_HOME/glib-2.0/settings/keyfile" <<'EOF'
[system/proxy]
mode='manual'
use-same-proxy=false
ignore-hosts=['localhost', '127.0.0.1', '::1']

[system/proxy/http]
enabled=true
host='ws-p0-proxy'
port=8119

[system/proxy/https]
host='ws-p0-proxy'
port=8119
EOF
fi
exec dbus-run-session -- /bin/sh -c '
    set -eu
    IFS= read -r passphrase </run/winshield-p0-login/unlock.fifo
    rm -f /run/winshield-p0-login/unlock.fifo
    test -n "$passphrase"
    printf "%s" "$passphrase" | gnome-keyring-daemon --unlock --components=secrets --control-directory="$GNOME_KEYRING_CONTROL" >/dev/null
    unset passphrase
    gnome-keyring-daemon --start --components=secrets --control-directory="$GNOME_KEYRING_CONTROL" >/dev/null
    dbus-send --session --print-reply --dest=org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.DBus.Properties.Get string:org.freedesktop.Secret.Collection string:Locked | grep -q "boolean false"
    dbus-send --session --print-reply --dest=org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service.SetAlias string:default objpath:/org/freedesktop/secrets/collection/login >/dev/null
    touch /run/winshield-p0-login/keyring-ready
    fcitx5 -d >/dev/null 2>&1; exec claude-desktop --ozone-platform=x11 --disable-gpu
'
