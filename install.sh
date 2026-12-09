#!/bin/sh
# pocketpress installer -- one binary, no Node, no runtime toolchain needed.
#
#   curl -fsSL https://raw.githubusercontent.com/thisisforlearn/pocketpress/main/install.sh | sh
#
# Options:  install.sh [--prebuilt|--from-source] [--version vX.Y.Z] [--prefix DIR]
# Env:      BLOG_REPO=owner/repo  BLOG_VERSION=vX.Y.Z|latest
#           BLOG_INSTALL_MODE=prebuilt|source   BLOG_PREFIX=DIR (same as --prefix)
# Piped (non-tty) installs default to the prebuilt binary unless
# --from-source or BLOG_INSTALL_MODE=source is given.
set -eu

# --- VARS (single block; env overrides win) ---------------------------------
REPO_OWNER="thisisforlearn"
REPO_NAME="pocketpress"
VERSION="latest"          # "latest" or a tag like "v0.3.0" (leading v optional)
# -----------------------------------------------------------------------------

if [ -n "${BLOG_REPO:-}" ]; then
    case "$BLOG_REPO" in
        */*)
            REPO_OWNER="${BLOG_REPO%%/*}"
            REPO_NAME="${BLOG_REPO##*/}"
            ;;
        *)
            printf 'install.sh: BLOG_REPO must look like owner/repo (got: %s)\n' "$BLOG_REPO" >&2
            exit 2
            ;;
    esac
fi
REPO_OWNER="${BLOG_REPO_OWNER:-$REPO_OWNER}"
REPO_NAME="${BLOG_REPO_NAME:-$REPO_NAME}"
VERSION="${BLOG_VERSION:-$VERSION}"

INSTALL_MODE="prebuilt"
MODE_SET=0
if [ -n "${BLOG_INSTALL_MODE:-}" ]; then
    INSTALL_MODE="$BLOG_INSTALL_MODE"
    MODE_SET=1
fi
PREFIX_OVERRIDE="${BLOG_PREFIX:-}"

usage() {
    cat <<'EOF'
Usage: install.sh [--prebuilt|--from-source] [--version vX.Y.Z] [--prefix DIR]

  --prebuilt        Download the prebuilt binary from GitHub Releases (default)
  --from-source     Build from source with cargo (needs Rust; uses -C target-cpu=native)
  --version vX.Y.Z  Install a specific release tag (default: latest)
  --prefix DIR      Install binary into DIR (default: $PREFIX/bin on Termux,
                    otherwise ~/.local/bin)
  -h, --help        Show this help

Env equivalents: BLOG_REPO=owner/repo, BLOG_VERSION=vX.Y.Z,
BLOG_INSTALL_MODE=prebuilt|source, BLOG_PREFIX=DIR.
EOF
}

die() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --from-source)
            INSTALL_MODE="source"
            MODE_SET=1
            ;;
        --prebuilt)
            INSTALL_MODE="prebuilt"
            MODE_SET=1
            ;;
        --version)
            [ $# -ge 2 ] || die "--version needs a value (e.g. --version v0.3.0)"
            VERSION="$2"
            shift
            ;;
        --version=*)
            VERSION="${1#--version=}"
            ;;
        --prefix)
            [ $# -ge 2 ] || die "--prefix needs a directory value"
            PREFIX_OVERRIDE="$2"
            shift
            ;;
        --prefix=*)
            PREFIX_OVERRIDE="${1#--prefix=}"
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown argument: $1 (try --help)"
            ;;
    esac
    shift
done

[ -n "$VERSION" ] || die "empty --version"
[ -n "$REPO_OWNER" ] && [ -n "$REPO_NAME" ] || die "empty repository owner/name"

# --- Temp dir + cleanup -------------------------------------------------------
TMP_WORK=""
cleanup() {
    if [ -n "$TMP_WORK" ] && [ -d "$TMP_WORK" ]; then
        rm -rf "$TMP_WORK"
    fi
}
trap cleanup 0
trap 'exit 130' INT
trap 'exit 129' HUP
trap 'exit 143' TERM
TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/pocketpress-install.XXXXXX")"

# --- Helpers ------------------------------------------------------------------
download_file() {
    # download_file URL DEST
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        if [ "$IS_TERMUX" -eq 1 ]; then
            die "need curl or wget to download: run  pkg install curl"
        fi
        die "need curl or wget to download pocketpress"
    fi
}

sha256_of() {
    # sha256_of FILE -> hex digest, or empty if no tool is available
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        printf ''
    fi
}

normalise_tag() {
    case "$1" in
        v*) printf '%s' "$1" ;;
        *)  printf 'v%s' "$1" ;;
    esac
}

# --- Detect Termux / Android --------------------------------------------------
IS_TERMUX=0
IS_ANDROID=0

UNAME_O="$(uname -o 2>/dev/null || uname -s 2>/dev/null || printf 'unknown')"
case "$UNAME_O" in
    *Android*|*android*) IS_ANDROID=1 ;;
esac

if [ -n "${TERMUX_VERSION:-}" ]; then
    IS_TERMUX=1
fi
if [ -d "/data/data/com.termux/files/usr" ]; then
    IS_TERMUX=1
fi
if [ -n "${PREFIX:-}" ]; then
    case "$PREFIX" in
        *com.termux*) IS_TERMUX=1 ;;
    esac
    if [ -d "$PREFIX/bin/com.termux" ]; then
        IS_TERMUX=1
    fi
fi
if [ "$IS_TERMUX" -eq 1 ]; then
    IS_ANDROID=1
fi

# --- Detect architecture and pick the release target --------------------------
ARCH_RAW="$(uname -m)"
ARCH=""
case "$ARCH_RAW" in
    aarch64|arm64)        ARCH="aarch64" ;;
    armv7l|armv6l|armhf)  ARCH="armv7" ;;
    x86_64|amd64)         ARCH="x86_64" ;;
    i386|i686|x86)
        die "32-bit x86 ($ARCH_RAW) is not supported by the prebuilt releases; build from source on a 64-bit system or use a 64-bit device"
        ;;
    *)
        die "unsupported architecture: $ARCH_RAW (supported: aarch64, armv7, x86_64)"
        ;;
esac

TARGET=""
if [ "$IS_ANDROID" -eq 1 ]; then
    # Termux/Android: the *-linux-android binary is correct natively.
    # A *-unknown-linux-gnu binary will NOT run here without a
    # proot/glibc wrapper, so never fall back to it on Android.
    case "$ARCH" in
        aarch64) TARGET="aarch64-linux-android" ;;
        x86_64)  TARGET="x86_64-linux-android" ;;
        armv7)   TARGET="" ;; # no armv7-android asset; handled below
    esac
else
    case "$ARCH" in
        aarch64) TARGET="aarch64-unknown-linux-gnu" ;;
        armv7)   TARGET="armv7-unknown-linux-gnueabihf" ;;
        x86_64)  TARGET="x86_64-unknown-linux-gnu" ;;
    esac
fi

if [ -z "$TARGET" ] && [ "$INSTALL_MODE" = "prebuilt" ]; then
    if [ "$MODE_SET" -eq 1 ]; then
        die "no prebuilt pocketpress asset exists for $ARCH_RAW on Android -- re-run with --from-source"
    fi
    printf 'install.sh: no prebuilt Android asset for %s; falling back to building from source.\n' "$ARCH_RAW" >&2
    INSTALL_MODE="source"
    MODE_SET=1
fi

# --- Install prefix -----------------------------------------------------------
INSTALL_BIN=""
if [ -n "$PREFIX_OVERRIDE" ]; then
    case "$PREFIX_OVERRIDE" in
        '~/'*) INSTALL_BIN="$HOME/${PREFIX_OVERRIDE#'~/'}" ;;
        '~')   INSTALL_BIN="$HOME" ;;
        *)     INSTALL_BIN="$PREFIX_OVERRIDE" ;;
    esac
elif [ "$IS_TERMUX" -eq 1 ]; then
    INSTALL_BIN="${PREFIX:-$HOME/.local}/bin"
else
    INSTALL_BIN="$HOME/.local/bin"
fi

# --- Interactive mode choice (only on a real tty, e.g. ./install.sh) ----------
if [ "$MODE_SET" -eq 0 ] && [ -t 0 ]; then
    printf '\nHow do you want to install pocketpress?\n'
    printf '  1) Prebuilt binary (recommended -- finishes in seconds, no toolchain)\n'
    printf '  2) Build from source (needs Rust; can take minutes on a phone;\n'
    printf '     uses -C target-cpu=native for this device)\n'
    while :; do
        printf 'Choose [1]: '
        if ! read -r choice; then
            choice=""
        fi
        case "$choice" in
            ""|1)
                INSTALL_MODE="prebuilt"
                break
                ;;
            2)
                INSTALL_MODE="source"
                break
                ;;
            *)
                printf 'Please enter 1 or 2.\n'
                ;;
        esac
    done
fi

case "$INSTALL_MODE" in
    prebuilt|source) ;;
    *)
        die "invalid install mode '$INSTALL_MODE' (expected prebuilt or source; BLOG_INSTALL_MODE)"
        ;;
esac

# --- Prebuilt path ------------------------------------------------------------
install_prebuilt() {
    TAG=""
    if [ "$VERSION" = "latest" ]; then
        # 1) Newest published GitHub Release.
        API_URL="https://api.github.com/repos/$REPO_OWNER/$REPO_NAME/releases/latest"
        printf 'Querying latest %s/%s release...\n' "$REPO_OWNER" "$REPO_NAME"
        if download_file "$API_URL" "$TMP_WORK/latest.json" 2>/dev/null; then
            TAG="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_WORK/latest.json" | head -n 1)"
        fi
        # 2) Fall back to the newest git tag -- a tag push exists for a
        #    while before its Release is published, and /releases/latest
        #    404s in that window (also covers a release job that only
        #    partially succeeded).
        if [ -z "$TAG" ]; then
            TAGS_URL="https://api.github.com/repos/$REPO_OWNER/$REPO_NAME/tags"
            printf 'No published release found; falling back to the newest tag...\n'
            if download_file "$TAGS_URL" "$TMP_WORK/tags.json" 2>/dev/null; then
                TAG="$(sed -n 's/.*"name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_WORK/tags.json" | head -n 1)"
            fi
        fi
        [ -n "$TAG" ] || die "could not resolve the latest pocketpress version from GitHub (the release may still be building -- give it a few minutes), or pass --version v0.3.0 explicitly, or install with --from-source"
    else
        TAG="$(normalise_tag "$VERSION")"
    fi

    VERSION_NUM="${TAG#v}"
    ASSET="pocketpress-${VERSION_NUM}-${TARGET}.tar.gz"
    URL="https://github.com/$REPO_OWNER/$REPO_NAME/releases/download/$TAG/$ASSET"

    printf 'Downloading %s (%s)...\n' "$ASSET" "$TAG"
    if ! download_file "$URL" "$TMP_WORK/$ASSET"; then
        die "download failed: $URL
Is there a release for $TAG with a $TARGET asset? See https://github.com/$REPO_OWNER/$REPO_NAME/releases -- if the release is still building, wait a few minutes or re-run with --from-source"
    fi

    # Verify against the release sha256sums.txt when one is published.
    SUMS_URL="https://github.com/$REPO_OWNER/$REPO_NAME/releases/download/$TAG/sha256sums.txt"
    if download_file "$SUMS_URL" "$TMP_WORK/sha256sums.txt" 2>/dev/null; then
        EXPECTED="$(awk -v asset="$ASSET" '{ name = $2; sub(/^\*/, "", name); if (name == asset) { print $1; exit } }' "$TMP_WORK/sha256sums.txt")"
        ACTUAL="$(sha256_of "$TMP_WORK/$ASSET")"
        if [ -n "$EXPECTED" ]; then
            if [ -z "$ACTUAL" ]; then
                printf 'install.sh: warning: no sha256 tool found, skipping checksum verification.\n' >&2
            elif [ "$EXPECTED" != "$ACTUAL" ]; then
                die "checksum mismatch for $ASSET (expected $EXPECTED, got $ACTUAL) -- refusing to install"
            else
                printf 'Checksum OK (sha256).\n'
            fi
        else
            printf 'install.sh: warning: %s not listed in sha256sums.txt; continuing.\n' "$ASSET" >&2
        fi
    else
        printf 'install.sh: warning: no sha256sums.txt published for %s; continuing without verification.\n' "$TAG" >&2
    fi

    EXTRACT_DIR="$TMP_WORK/extract"
    mkdir -p "$EXTRACT_DIR"
    tar -xzf "$TMP_WORK/$ASSET" -C "$EXTRACT_DIR"

    BIN_SRC="$(find "$EXTRACT_DIR" -type f -name pocketpress -print | head -n 1)"
    [ -n "$BIN_SRC" ] || die "archive $ASSET did not contain a pocketpress binary"

    mkdir -p "$INSTALL_BIN"
    cp "$BIN_SRC" "$INSTALL_BIN/pocketpress"
    chmod +x "$INSTALL_BIN/pocketpress"
}

# --- Build-from-source path ---------------------------------------------------
install_from_source() {
    if ! command -v cargo >/dev/null 2>&1; then
        printf 'install.sh: Rust (cargo) is required to build from source, but was not found.\n' >&2
        if [ "$IS_TERMUX" -eq 1 ]; then
            printf 'On Termux, install it with:\n  pkg install rust git\n' >&2
        else
            printf 'Install Rust with rustup:\n  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh\n' >&2
            printf '(or your distro'"'"'s cargo package, e.g. sudo apt install cargo)\n' >&2
        fi
        printf 'Then re-run this installer with --from-source.\n' >&2
        exit 1
    fi

    SRC_DIR=""
    # Already inside a checkout? Use it (works for ./install.sh in the repo).
    if [ -f "./Cargo.toml" ]; then
        SRC_DIR="."
    fi
    if [ -z "$SRC_DIR" ] && [ -n "${0:-}" ]; then
        case "$0" in
            */*)
                SCRIPT_DIR="$(dirname "$0")"
                if [ -f "$SCRIPT_DIR/Cargo.toml" ]; then
                    SRC_DIR="$SCRIPT_DIR"
                fi
                ;;
        esac
    fi

    if [ -z "$SRC_DIR" ]; then
        if ! command -v git >/dev/null 2>&1; then
            if [ "$IS_TERMUX" -eq 1 ]; then
                die "git is required to clone the source: run  pkg install git"
            fi
            die "git is required to clone the source (or run this script from a checkout)"
        fi
        SRC_DIR="$TMP_WORK/src"
        REPO_URL="https://github.com/$REPO_OWNER/$REPO_NAME.git"
        if [ "$VERSION" = "latest" ]; then
            printf 'Cloning %s...\n' "$REPO_URL"
            git clone --depth 1 "$REPO_URL" "$SRC_DIR"
        else
            TAG="$(normalise_tag "$VERSION")"
            printf 'Cloning %s at %s...\n' "$REPO_URL" "$TAG"
            git clone --depth 1 --branch "$TAG" "$REPO_URL" "$SRC_DIR"
        fi
    else
        printf 'Building from local source in %s...\n' "$SRC_DIR"
    fi

    # Cargo.toml's [profile.release] already sets opt-level=3, lto="fat",
    # codegen-units=1, panic="abort", strip="symbols". On top of that we
    # optimise for THIS machine -- safe here because the binary you build
    # is the binary you run on this device.
    printf 'Building release binary (this can take several minutes on a phone)...\n'
    (
        cd "$SRC_DIR"
        RUSTFLAGS="-C target-cpu=native${RUSTFLAGS:+ $RUSTFLAGS}" cargo build --release
    )

    SRC_BIN="$SRC_DIR/target/release/pocketpress"
    [ -f "$SRC_BIN" ] || die "build finished but $SRC_BIN not found"

    mkdir -p "$INSTALL_BIN"
    cp "$SRC_BIN" "$INSTALL_BIN/pocketpress"
    chmod +x "$INSTALL_BIN/pocketpress"
}

# --- Run ----------------------------------------------------------------------
printf 'pocketpress installer: %s, %s, mode=%s, repo=%s/%s\n' "$UNAME_O" "$ARCH_RAW" "$INSTALL_MODE" "$REPO_OWNER" "$REPO_NAME"
if [ "$IS_TERMUX" -eq 1 ]; then
    printf 'Detected Termux/Android -- targeting the native Android binary.\n'
    printf 'Tip: run  termux-wake-lock  in a tmux/nohup session so Android does not\n'
    printf '     freeze the blog while your screen is off (see README.md).\n'
fi
printf 'Installing binary to %s\n\n' "$INSTALL_BIN"

if [ "$INSTALL_MODE" = "source" ]; then
    install_from_source
else
    install_prebuilt
fi

# --- Post-install -------------------------------------------------------------
printf '\nInstalled: %s/pocketpress\n' "$INSTALL_BIN"
case ":$PATH:" in
    *":$INSTALL_BIN:"*) ;;
    *)
        printf 'Note: %s is not on your PATH. Add it, e.g.:\n  export PATH="%s:$PATH"\n' "$INSTALL_BIN" "$INSTALL_BIN"
        ;;
esac

cat <<'EOF'

Run it (binds 127.0.0.1:8080 by default, data in ./data):

  pocketpress

  # pick a different port if 8080 is busy (flags override BLOG_ADDR;
  # in a terminal, just running pocketpress will ask you to choose):
  pocketpress --port 9000

  # overrides, if you need them:
  BLOG_ADDR=127.0.0.1:8080 BLOG_DATA=./data pocketpress

First visit: open http://127.0.0.1:8080/setup to create the admin account.

Expose it with a Cloudflare Tunnel (app stays on localhost only):

  cloudflared tunnel --url http://127.0.0.1:8080

No data directory is created by the installer; pocketpress creates
$BLOG_DATA (default ./data) on first run -- run it from a writable
directory, or point BLOG_DATA somewhere writable.
EOF
