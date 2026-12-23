# WinShield container tier application image (P0 recipe)
# Reproducible local build from official upstream apt repositories only.
# Compatible with bundled launch.sh, start-container.ps1, and seccomp.json.
# Keeps Chromium sandbox and least-privilege defaults; zero embedded tokens, subscriptions, or personal paths.
FROM --platform=linux/amd64 debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

ENV DEBIAN_FRONTEND=noninteractive \
    DISPLAY=:0

# 1) Core tools, D-Bus, GNOME Keyring, Fcitx5 Chinese IME, and CJK fonts from official Debian repos
RUN apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
        dbus-x11 \
        gnome-keyring \
        libsecret-tools \
        fcitx5 \
        fcitx5-chinese-addons \
        fcitx5-frontend-gtk3 \
        fcitx5-frontend-gtk4 \
        fonts-noto-cjk \
    && rm -rf /var/lib/apt/lists/*

# 2) Official Google Chrome repository (signed-by keyring)
RUN install -d -m 0755 /usr/share/keyrings \
    && curl -fsSL https://dl.google.com/linux/linux_signing_key.pub \
        | gpg --dearmor -o /usr/share/keyrings/google-chrome.gpg \
    && chmod 0644 /usr/share/keyrings/google-chrome.gpg \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] https://dl.google.com/linux/chrome/deb/ stable main" \
        > /etc/apt/sources.list.d/google-chrome.list \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        google-chrome-stable \
    && rm -f /etc/apt/sources.list.d/google-chrome.list \
    && rm -rf /var/lib/apt/lists/*

# 3) Official Anthropic Claude Desktop repository (signed-by keyring)
RUN curl -fsSLo /usr/share/keyrings/claude-desktop-archive-keyring.asc \
        https://downloads.claude.ai/claude-desktop/key.asc \
    && chmod 0644 /usr/share/keyrings/claude-desktop-archive-keyring.asc \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/claude-desktop-archive-keyring.asc] https://downloads.claude.ai/claude-desktop/apt/stable stable main" \
        > /etc/apt/sources.list.d/claude-desktop.list \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        claude-desktop \
    && rm -rf /var/lib/apt/lists/*

# 4) Non-root desktop user (tester, uid/gid 1000) and runtime dir matching launch.sh
RUN useradd -m -u 1000 -s /bin/bash tester \
    && install -d -m 0700 -o tester -g tester /run/winshield-p0-login

WORKDIR /home/tester
ENTRYPOINT ["/bin/sleep"]
CMD ["infinity"]
