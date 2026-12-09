# pocketpress

A blog that is one file. `pocketpress` is a single Rust binary — SQLite inside, no Node,
no runtime toolchain, no database server to nurse — written to run happily on a phone
in Termux or a small Linux server, and to be reached through a Cloudflare Tunnel so
it never needs to accept a connection from the open internet directly.

Write, publish, done. The binary serves the blog; everything else is a detail.

## Quick start (Termux, prebuilt — recommended)

This downloads the prebuilt binary for your device in seconds. No Rust required.

```sh
curl -fsSL https://raw.githubusercontent.com/thisisforlearn/pocketpress/main/install.sh | sh
```

On Termux the installer picks the native `aarch64-linux-android` (or `x86_64-linux-android`)
build — *not* the Linux-gnu build, which does not run on Android without a proot/glibc
wrapper. Downloaded tarballs are verified against the release `sha256sums.txt` when one
is published.

Then run it and open the setup page:

```sh
pocketpress                      # serves http://127.0.0.1:8080
pocketpress --port 9000          # ...on another port if 8080 is busy
                                 # (or run plain `pocketpress` in a terminal and
                                 # it will ask you to pick a new port)
# first visit: http://127.0.0.1:8080/setup  -> create the admin account
```

Options: `install.sh --from-source`, `--version v0.3.0`, `--prefix DIR`
(env equivalents: `BLOG_INSTALL_MODE`, `BLOG_VERSION`, `BLOG_PREFIX`, `BLOG_REPO=owner/repo`).
Run the downloaded script with `./install.sh` and it will ask which path you want;
when piped through `curl | sh` it defaults to the prebuilt binary.
Updating later is just re-running the same one-liner — your data directory is untouched.

## Build from source

Needs a Rust toolchain and `git`:

```sh
# Termux
pkg install rust git
# Debian/Ubuntu:  sudo apt install cargo   (or use rustup: https://rustup.rs)

git clone https://github.com/thisisforlearn/pocketpress.git
cd pocketpress
cargo build --release
./target/release/pocketpress
```

The release profile in `Cargo.toml` is deliberately aggressive, because the result is a
binary you keep for a long time:

| Setting | Effect | Trade-off |
|---|---|---|
| `opt-level = 3` | Maximum compiler optimisation | Slower builds |
| `lto = "fat"` | Whole-program link-time optimisation across all crates | Noticeably slower final link |
| `codegen-units = 1` | One codegen unit — best optimisation decisions | No parallel codegen; slowest builds |
| `panic = "abort"` | Panics abort instead of unwinding — smaller binary, no unwind tables | A panic kills the process instead of being caught; the blog must be restarted (see *Honest notes*) |
| `strip = "symbols"` | Strips the symbol table | Smaller binary; crash backtraces/debugging are harder |

The installer’s `install.sh --from-source` path additionally builds with
`RUSTFLAGS="-C target-cpu=native"`. That is safe **only** for a binary that will run on
the machine that built it (which is exactly the local case). Prebuilt release binaries
never use `native` — CI targets portable baselines (`cortex-a53` on ARM64, `x86-64-v2`
on x86_64, `generic` on ARMv7) — so a binary built on one machine runs on everyone else’s.

## Run

```sh
pocketpress
BLOG_ADDR=127.0.0.1:8080 BLOG_DATA=./data pocketpress   # the defaults, spelled out
pocketpress --port 9000                                # same, port chosen by flag (flags beat env)
```

| Env var | Default | Meaning |
|---|---|---|
| `BLOG_ADDR` | `127.0.0.1:8080` | Address the server binds. Keep it on loopback and tunnel in (below). |
| `BLOG_DATA` | `./data` | Directory for the SQLite database (`blog.db`) and uploaded media. Must be writable. |

First run:

1. Visit `http://127.0.0.1:8080/setup` and create the **admin** account.
2. Readers self-register at `/register`. Passwords are never stored in plaintext —
   they are PBKDF2-hashed in the SQLite database.

## Cloudflare Tunnel

The intended way to publish: the blog binds loopback only, and Cloudflare Tunnel
reaches out from the device to Cloudflare, so no port is ever opened on your network
and no LAN/internet client can connect to the app directly.

Quick tunnel (random `trycloudflare.com` URL, fine for trying it out):

```sh
cloudflared tunnel --url http://127.0.0.1:8080
```

Named tunnel (stable hostname on your own domain):

```sh
cloudflared tunnel login
cloudflared tunnel create pocketpress
cloudflared tunnel route dns pocketpress blog.example.com
```

…and in `~/.cloudflared/config.yml`:

```yaml
tunnel: pocketpress
credentials-file: /home/you/.cloudflared/<tunnel-id>.json
ingress:
  - hostname: blog.example.com
    service: http://localhost:8080
  - service: http_status:404
```

Then: `cloudflared tunnel run pocketpress`. Note the service is `http://localhost:8080` —
because the app only listens on loopback, the tunnel is the *only* way in, which is
the point.

## Keeping it alive on Termux/Android

Android aggressively freezes background processes. Practical habits:

```sh
termux-wake-lock                 # stop the CPU sleeping while the blog runs
pkg install tmux                 # optional, but very handy
tmux new -s blog                 # start the blog in a named session…
pocketpress                         # …detach with Ctrl-b d, reattach: tmux attach -t blog
```

Or without tmux: `nohup pocketpress > blog.log 2>&1 &` (then `fg`/`jobs` to manage it,
and expect to restart it after a reboot or an app kill). Neither survives Android
deciding to kill Termux outright — that is an OS policy, not an app bug; just re-run `pocketpress`.

## Features

- Posts with drafts, in a light Markdown dialect, plus tags and full-text-ish search
- RSS at `/rss.xml`
- Open comments (visitors leave notes without an account gate)
- Media uploads — images and video, up to 25 MB per file, stored under `$BLOG_DATA`
- Settings page for the blog title/tagline and socials (GitHub, GitLab, Hugging Face, email)
- Accounts: admin via `/setup`, readers via `/register`, PBKDF2 password hashing in SQLite

### Appearance

`pocketpress` ships with the notebook-stamp design, in light and dark modes. The
"Dark mode" / "Light mode" button in the nav toggles it; the choice is remembered on
that device (`localStorage`), and otherwise the mode follows the device's system
light/dark setting. Sharing a link with `?theme=dark` or `?theme=light` sets that mode
for the visitor. It works on phones (320px+) and desktops, and respects reduced-motion
and print styles.

## Downloads

Prebuilt tarballs are produced by GitHub Actions for every `v*` tag
(`.github/workflows/release.yml`) and attached to the GitHub Release with a combined
`sha256sums.txt`. Each tarball contains the `pocketpress` binary, this README, and the
license if present.

| Target | Asset | Runs on |
|---|---|---|
| `aarch64-linux-android` | `pocketpress-<version>-aarch64-linux-android.tar.gz` | Termux / Android (ARM64 phones) |
| `x86_64-linux-android` | `pocketpress-<version>-x86_64-linux-android.tar.gz` | Android emulator, x86 tablets |
| `aarch64-unknown-linux-gnu` | `pocketpress-<version>-aarch64-unknown-linux-gnu.tar.gz` | Linux ARM servers/boards (glibc) |
| `armv7-unknown-linux-gnueabihf` | `pocketpress-<version>-armv7-unknown-linux-gnueabihf.tar.gz` | Older 32-bit ARM Linux boards/phones |
| `x86_64-unknown-linux-gnu` | `pocketpress-<version>-x86_64-unknown-linux-gnu.tar.gz` | Linux x86_64 servers/desktops (glibc) |

*(Table is the contract; exact versions appear only on the Releases page —
check there for the current release rather than trusting a version number printed here.)*

## Repository mirrors

GitHub (`thisisforlearn/pocketpress`) is canonical — releases, binaries, and issues live there.
GitLab (`neko-meow/pocketpress`) is a mirror; its CI (`.gitlab-ci.yml`) rebuilds the Linux
tarballs on tags, but GitHub Releases remain the canonical binaries.

To create/refresh the mirror from a clone:

```sh
git remote add gitlab https://gitlab.com/neko-meow/pocketpress.git   # once
git push --mirror gitlab                                          # every time
```

## Updating

Re-run the installer one-liner. It replaces only the binary — `$BLOG_DATA` is never
touched — so updating is safe. Back up first if you are cautious by nature (see below).

## Troubleshooting

- **“Address already in use” / port in use** — another `pocketpress` (or anything else) is
  already on `BLOG_ADDR`. Stop it, or pick another port: `pocketpress --port 8081`
  (run interactively and pocketpress will offer you the next free port itself).
- **`Exec format error` when running the binary** — wrong build for this device. The classic
  case: a `*-unknown-linux-gnu` binary on Termux/Android. Reinstall and let the installer
  choose the `*-linux-android` target, or download the matching asset from the table above.
  (On a Linux server, the reverse also holds — use the `linux-gnu` asset, not Android.)
- **Data directory errors / read-only database** — `$BLOG_DATA` (default `./data`) must be
  writable by the user running the blog. Point it somewhere writable:
  `BLOG_DATA=~/pocketpress-data pocketpress`.
- **Blog unreachable but process running** — it binds loopback by design. Check the tunnel
  (`cloudflared tunnel --url http://127.0.0.1:8080` for a quick test) rather than opening
  the port to the LAN.
- **Installer cannot find the latest release** — pass an explicit version:
  `install.sh --version v0.3.0` (version strings work with or without the leading `v`).

## Honest notes

- **One process, personal scale.** `pocketpress` is a single-process server with one SQLite
  file. That is a feature for a personal blog and a hard ceiling beyond it: no horizontal
  scaling, and concurrent heavy writing will queue on SQLite. It is intended for
  personal-blog traffic, not a high-traffic publication.
- **`panic = "abort"`** means an unexpected panic terminates the process rather than
  being recovered in-process. Keep it running under tmux/nohup/a supervisor you can
  restart it from.
- **Backup = copy the data directory** (above all `blog.db`, ideally while stopped, or
  with SQLite’s WAL checkpointed). There is no separate backup system to learn — the
  file is the blog.
