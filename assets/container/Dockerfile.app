# WinShield container tier application image (P1 recipe)
# Reproducible local build from official upstream apt repositories only.
# Compatible with bundled launch.sh, start-container.ps1, and 326-syscall seccomp.json.
# Keeps Chromium sandbox and least-privilege defaults; zero embedded tokens, subscriptions, or personal paths.
FROM debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b

ARG WINSHIELD_RECIPE_VERSION=p1-v1
ARG GOOGLE_GPG_FPR=EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796
ARG CLAUDE_GPG_FPR=31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE

ENV DEBIAN_FRONTEND=noninteractive \
    DISPLAY=:0

# 1) Core desktop runtime, libglib2.0-bin (prevents pulling heavy KDE5/KF5 alternative),
#    D-Bus, GNOME Keyring, and Fcitx5 Chinese IME (BuildKit apt cache mount for resumable downloads)
RUN rm -f /etc/apt/apt.conf.d/docker-clean \
    && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
        libglib2.0-bin \
        dbus-x11 \
        gnome-keyring \
        libsecret-tools \
        fcitx5 \
        fcitx5-chinese-addons \
        fcitx5-frontend-gtk3 \
        fcitx5-frontend-gtk4

# 2) Independent CJK fonts layer (cached separately from Chrome/Claude)
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        fonts-noto-cjk

# 3) Independent Google Chrome layer (official repo + pinned GPG primary fingerprint)
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    install -d -m 0755 /usr/share/keyrings \
    && curl -fsSL https://dl.google.com/linux/linux_signing_key.pub \
        | gpg --batch --dearmor -o /usr/share/keyrings/google-chrome.gpg \
    && chmod 0644 /usr/share/keyrings/google-chrome.gpg \
    && got_fpr="$(gpg --batch --show-keys --with-colons /usr/share/keyrings/google-chrome.gpg | awk -F: '$1=="fpr"{print $10; exit}')" \
    && test "$got_fpr" = "$GOOGLE_GPG_FPR" \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] https://dl.google.com/linux/chrome/deb/ stable main" \
        > /etc/apt/sources.list.d/google-chrome.list \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        google-chrome-stable \
    && rm -f /etc/apt/sources.list.d/google-chrome.list

# 4) Independent Anthropic Claude Desktop layer (official repo + pinned GPG primary fingerprint)
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    curl -fsSLo /usr/share/keyrings/claude-desktop-archive-keyring.asc \
        https://downloads.claude.ai/claude-desktop/key.asc \
    && chmod 0644 /usr/share/keyrings/claude-desktop-archive-keyring.asc \
    && got_fpr="$(gpg --batch --show-keys --with-colons /usr/share/keyrings/claude-desktop-archive-keyring.asc | awk -F: '$1=="fpr"{print $10; exit}')" \
    && test "$got_fpr" = "$CLAUDE_GPG_FPR" \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/claude-desktop-archive-keyring.asc] https://downloads.claude.ai/claude-desktop/apt/stable stable main" \
        > /etc/apt/sources.list.d/claude-desktop.list \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        claude-desktop

# 5) Non-root desktop user (tester, uid/gid 1000), runtime dir, package manifest, and image-contract verification
COPY image-contract.sh /usr/local/bin/winshield-image-contract
RUN useradd -m -u 1000 -s /bin/bash tester \
    && install -d -m 0700 -o tester -g tester /run/winshield-p0-login \
    && sed -i 's/\r$//' /usr/local/bin/winshield-image-contract \
    && chmod 0755 /usr/local/bin/winshield-image-contract \
    && /usr/local/bin/winshield-image-contract | tee /etc/winshield-image-contract.txt \
    && dpkg-query -W -f='${Package}=${Version}\n' claude-desktop google-chrome-stable fcitx5 gnome-keyring > /etc/winshield-packages.env

LABEL org.winshield.recipe="${WINSHIELD_RECIPE_VERSION}" \
      org.winshield.base-digest="debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b" \
      org.winshield.google-key-fpr="${GOOGLE_GPG_FPR}" \
      org.winshield.claude-key-fpr="${CLAUDE_GPG_FPR}"

WORKDIR /home/tester
ENTRYPOINT ["/bin/sleep"]
CMD ["infinity"]
