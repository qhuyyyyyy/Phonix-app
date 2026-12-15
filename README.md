# Phonix

<p align="center"><img src="assets/logo.svg" width="160" alt="Phonix logo"></p>

Phonix is a messaging app written in Rust. It ships as a single file. Open it, click Install on the welcome screen, and log in. The whole app is under 3 MB, and the server idles at around 5 MB of RAM.

Developed and made by **Quang Huy**.

## Preview

A short intro video, from first download to inside the app, is attached to the latest release: [Phonix releases](https://github.com/qhuyyyyyy/Phonix-app/releases).

## What's inside

Chat in channels, see who is online, and pick up your history where you left it. Add friends by username, message them privately, or create your own server and let people join.

Voice calls, video calls, and screen sharing run over WebRTC with public STUN and TURN servers, so two machines on different networks can still connect. Calls are end-to-end encrypted. The server only relays the handshake.

Decoration costs nothing. Avatar frames, avatar colors, profile banners, and themes are open to every account. Click a name to see their profile and the date they joined.

The app speaks 14 languages. On first launch it follows your system language. You can change it any time in Settings, next to your name.

Every message has a report button. Reports are scored against the message and its context, so a joke between friends loses points instead of getting punished. High scores are flagged for a human to review. The app never bans anyone on its own.

There is a bug report button that sends straight to the admin. The admin reads reports with a private key set in the `PHONIX_ADMIN_KEY` environment variable.

## Security

Passwords are hashed with Argon2id. Session tokens are stored server-side only as SHA-256 hashes. Five wrong passwords lock the account for five minutes. User content is escaped before it is displayed.

Registering sends a verification code to your email. Logging in does not, unless the device is new, in which case a code is required before the session starts. Google sign-in is supported. Set `GOOGLE_CLIENT_ID` on the server and the "Continue with Google" button appears on the login screen. ID tokens are verified with Google before an account is created.

Updates download automatically, but an update only installs when its SHA-256 matches the release manifest. A bad checksum cancels the update and keeps the current version.

Phonix is open source under the MIT license. The admin key, release signing keys, and the official server's detailed moderation thresholds are not in this repo.

## Running it

Download `Phonix.exe` and double-click it. The app opens its interface in your browser.

From source:

```bash
cargo run --release
```

The app listens on port 8787 by default. Change it with the `PORT` variable. Account and message data lives in `%APPDATA%\Phonix` on Windows and `~/.local/share/Phonix` on Linux. Set `PHONIX_DATA` to store it elsewhere.

To let friends in other places join the same space, run one public Phonix server and have everyone connect to it. An exe running on a personal machine only serves that machine's local network.

## License

MIT. See `LICENSE`.
