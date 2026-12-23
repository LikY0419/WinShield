# WinShield container tier application image (P1-v3 recipe)
# Reproducible local build from official upstream apt repositories only.
# Compatible with bundled launch.sh, start-container.ps1, and 327-syscall seccomp.json.
# Keeps Chromium sandbox and least-privilege defaults; zero embedded tokens, subscriptions, or personal paths.
FROM debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b

ARG WINSHIELD_RECIPE_VERSION=p1-v3
ARG CLAUDE_VERSION=19.56994.1
ARG GOOGLE_GPG_FPR=EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796
ARG CLAUDE_GPG_FPR=31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE

ENV DEBIAN_FRONTEND=noninteractive \
    DISPLAY=:0 \
    LANG=C.UTF-8

# Fail fast if build proxy was not injected (prevents silent direct egress during build)
RUN test -n "${http_proxy:-}" || { echo "build proxy missing: pass --build-arg http_proxy=http://host.docker.internal:17896" >&2; exit 1; }

# H-4 + M-1: Remove Debian docker-clean so BuildKit apt archive cache survives retries,
# AND disable apt binary index cache files (pkgcache.bin / srcpkgcache.bin) so each layer
# does not bake ~91 MB of binary cache into the image (~360 MB total saved).
RUN rm -f /etc/apt/apt.conf.d/docker-clean \
    && printf 'Dir::Cache::pkgcache "";\nDir::Cache::srcpkgcache "";\n' > /etc/apt/apt.conf.d/no-bin-cache

# 1) Core desktop runtime, libglib2.0-bin (in claude-desktop Depends; avoids KDE5/KF5 bloat and provides gio),
#    desktop-file-utils, procps (pkill), git, x11-utils (xwininfo for window verification),
#    D-Bus, GNOME Keyring, and Fcitx5 Chinese IME (GTK3 + GTK4 modules kept per Electron 36+ GNOME default)
RUN --mount=type=cache,id=winshield-apt,target=/var/cache/apt/archives,sharing=locked \
    apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
        libglib2.0-bin \
        desktop-file-utils \
        procps \
        git \
        x11-utils \
        dbus-x11 \
        gnome-keyring \
        libsecret-tools \
        fcitx5 \
        fcitx5-chinese-addons \
        fcitx5-frontend-gtk3 \
        fcitx5-frontend-gtk4 \
    && rm -rf /var/lib/apt/lists/*

# 2) Independent CJK fonts layer (cached separately from Chrome/Claude)
RUN --mount=type=cache,id=winshield-apt,target=/var/cache/apt/archives,sharing=locked \
    apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        fonts-noto-cjk \
    && rm -rf /var/lib/apt/lists/*

# Install key-pinning and image-contract helpers (normalize CRLF for Windows checkouts)
COPY pin-key.sh image-contract.sh /usr/local/sbin/
RUN sed -i 's/\r$//' /usr/local/sbin/pin-key.sh /usr/local/sbin/image-contract.sh \
    && chmod 0755 /usr/local/sbin/pin-key.sh /usr/local/sbin/image-contract.sh

# 3) Independent Google Chrome layer (H-2: strict primary key export only; keeps postinst google-chrome.sources)
RUN --mount=type=cache,id=winshield-apt,target=/var/cache/apt/archives,sharing=locked \
    install -d -m 0755 /usr/share/keyrings \
    && curl -fsSL --retry 5 -o /tmp/google-key.pub https://dl.google.com/linux/linux_signing_key.pub \
    && /usr/local/sbin/pin-key.sh /tmp/google-key.pub "$GOOGLE_GPG_FPR" /usr/share/keyrings/google-chrome.gpg \
    && rm -f /tmp/google-key.pub \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] https://dl.google.com/linux/chrome/deb/ stable main" \
        > /etc/apt/sources.list.d/google-chrome.list \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        google-chrome-stable \
    && rm -f /etc/apt/sources.list.d/google-chrome.list \
    && rm -rf /var/lib/apt/lists/*

# 4) Independent Anthropic Claude Desktop layer (H-2: strict primary key export; M-2: pinned CLAUDE_VERSION)
RUN --mount=type=cache,id=winshield-apt,target=/var/cache/apt/archives,sharing=locked \
    curl -fsSL --retry 5 -o /tmp/claude-key.asc https://downloads.claude.ai/claude-desktop/key.asc \
    && /usr/local/sbin/pin-key.sh /tmp/claude-key.asc "$CLAUDE_GPG_FPR" /usr/share/keyrings/claude-desktop.gpg \
    && rm -f /tmp/claude-key.asc \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/claude-desktop.gpg] https://downloads.claude.ai/claude-desktop/apt/stable stable main" \
        > /etc/apt/sources.list.d/claude-desktop.list \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        "claude-desktop=${CLAUDE_VERSION}" \
    && rm -rf /var/lib/apt/lists/*

# 5) System-wide fcitx5 Chinese IME config in /etc/xdg (H-5), HTTPS Debian sources (M-5),
#    M-10 post-config apt-get update cleanliness verification, tester user, manifest, and static contract gate
COPY fcitx5/ /etc/xdg/fcitx5/
RUN sed -i 's/\r$//' /etc/xdg/fcitx5/profile /etc/xdg/fcitx5/config \
    && chmod 0644 /etc/xdg/fcitx5/profile /etc/xdg/fcitx5/config \
    && sed -i 's#http://deb.debian.org#https://deb.debian.org#g' /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Retries=5 update > /tmp/apt-verify.log 2>&1 \
    && { ! grep -E '^(E:|W:|Err:)' /tmp/apt-verify.log || { cat /tmp/apt-verify.log >&2; exit 1; }; } \
    && rm -rf /tmp/apt-verify.log /var/lib/apt/lists/* \
    && dbus-uuidgen --ensure \
    && useradd -m -u 1000 -s /bin/bash tester \
    && install -d -m 0700 -o tester -g tester /run/winshield-p0-login \
    && install -d -m 0755 /usr/share/winshield \
    && dpkg-query -W -f='${Package}\t${Version}\n' > /usr/share/winshield/manifest.txt \
    && dpkg-query -W -f='${Package}=${Version}\n' claude-desktop google-chrome-stable fcitx5 gnome-keyring > /etc/winshield-packages.env \
    && sh /usr/local/sbin/image-contract.sh --static

LABEL org.winshield.recipe="${WINSHIELD_RECIPE_VERSION}" \
      org.winshield.claude-version="${CLAUDE_VERSION}" \
      org.winshield.base-digest="debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b" \
      org.winshield.google-key-fpr="${GOOGLE_GPG_FPR}" \
      org.winshield.claude-key-fpr="${CLAUDE_GPG_FPR}"

WORKDIR /home/tester
ENTRYPOINT ["/bin/sleep"]
CMD ["infinity"]
