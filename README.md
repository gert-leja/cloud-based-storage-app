# Enviro 0.4.4 - self-hosted encrypted cloud storage

Node.js + SQLite. Files are encrypted **in the browser** (AES-256-GCM); the server only stores ciphertext.

## Deploy with Docker
1. `cp .env.example .env` and set `ENVIRO_SECRET` (long random string) and `PUBLIC_URL` (must be `https://...`).
2. `mkdir -p data backups rclone && sudo chown -R 1000:1000 data backups rclone`
3. `docker compose up -d -build`
4. Create accounts (server only): `docker compose exec enviro node cli.js add-user alice`
   The user signs in with the temporary password and chooses their own.

The bundled `docker-compose.yml` uses Caddy for a public domain with automatic HTTPS. For Tailscale, remove the `caddy` service, map `127.0.0.1:<port>:3000` on the `enviro` service, keep `PORT: "3000"`, and run `sudo tailscale serve -bg <port>`.

## Controller commands (`docker compose exec enviro node cli.js ...`)
| Command | What it does |
|-|-|
| `add-user <name> [-password <temp>] [-quota-gb 50]` | Create an account |
| `list-users` | Usage, quota and setup state per user |
| `set-quota <name> <gb>` | Change a user's limit |
| `remove-user <name>` | Delete an account and all its files (no confirmation) |
| `maint-banner "text"` | Show a banner on every screen (`""` removes it, no text shows the current one) |
| `active-uploads [-within 60] [-wait [-timeout <s>] [-interval 5]]` | Who is uploading right now. With `-wait` it blocks until nobody is. Exit code 0 = idle, 3 = busy, 2 = `-wait` timed out |
| `signout-all [-force]` | End every session. Refuses while uploads are running unless `-force` |
| `backup` | Run a backup now |

## Using Enviro
- **Home:** recently opened files and the 5 most recent uploads. On phones the bottom bar (Home, Files, Photos, Bin, About, Settings) stays on screen while scrolling.
- **Select:** tap *Select* (or long-press a file on a phone) to pick several files, then download them as one zip, move them to the bin, or restore/delete them from the bin. Zip downloads are built in the browser, only after every file has been read, and are limited to 1 GB.
- **Uploads:** the progress panel shows at most 5 files; the rest appear as "N more files waiting for upload".
- **Photo thumbnails:** the browser creates and encrypts small thumbnails for the grid and file rows. It generates missing thumbnails for older photos as they come into view, one at a time. Opening and downloading uses the full-resolution original. Thumbnails count towards your storage quota.
- **Load all thumbnails:** Settings can generate missing thumbnails for images in your files, including items you haven’t scrolled to. The progress shows files that are ready, remaining, or couldn’t be processed.
- **Recent logins:** About shows the last three successful sign-ins for your account, with the IP address, device type reported by the browser, and local date and time. Recording starts when this version is installed.

## Backups
Every `BACKUP_EVERY_HOURS` (default 24) the server writes `enviro-db-<timestamp>.tar.gz` (database + accounts file) to `BACKUP_DIR`, keeping at most `BACKUP_KEEP` (default **15**); the oldest are deleted first, and only files with that name pattern are touched. If `RCLONE_REMOTE` is set, the archive is copied offsite and the encrypted file blobs are synced there incrementally (offsite copies are not pruned automatically). Keep a copy of `ENVIRO_SECRET` somewhere separate.

## Security notes
- HTTPS enforced (redirect + HSTS); cookies are HttpOnly, Secure, SameSite=Strict; CSRF header required on state-changing calls; strict CSP.
- SQL is parameterised; ids, sizes and inputs are validated server-side; the UI renders text with `textContent` only.
- Login is rate-limited; the server stores only a scrypt hash of a derived login secret.
- File names, types and contents are encrypted. The server can see sizes, upload times and which files were opened.
- Forgotten password = unrecoverable files. This is by design.
- HEIC photos display in Safari. Browsers without HEIC support can show a generated thumbnail and offer a download of the original.

## Connection loss
- **Uploads** go up in encrypted 4 MB chunks. A file only appears in your list once every chunk has arrived at its exact size, so an interrupted upload never shows up as a (broken) file. Each step is retried automatically with a growing pause and waits for the network to return; if it still fails, the half-uploaded data is deleted and the space is freed. Leftovers from a crash are removed after 24 hours.
- **Downloads** are all-or-nothing: the browser fetches and decrypts every chunk (each one is integrity-checked) and only then hands you the file or zip. A dropped connection is retried; if it can't recover you get an error, never a partial file.
- **Server crashes / power loss:** chunks and the accounts file are written to a temporary name, flushed to disk and renamed into place, so they are either complete or absent.
- **Backups** are written as `.partial`, read back to verify, then renamed; leftovers from a killed backup are cleaned up. The offsite file sync is skipped if the local blobs folder looks incomplete, so a damaged server can't overwrite a good offsite copy.

## Updating without interrupting uploads
```bash
docker compose exec enviro node cli.js maint-banner "Updating in a few minutes, please finish uploads"
docker compose exec enviro node cli.js active-uploads -wait      # returns when nobody has been uploading for 60s
docker compose exec enviro node cli.js signout-all                # refuses if anyone is mid-upload
docker compose up -d -build
docker compose exec enviro node cli.js maint-banner ""
```
"Busy" means a user has an upload with activity in the last 60 seconds (`-within` changes this) or finished one in that window, because they may be between two files of a queue. Abandoned half-uploads are listed separately and don't count as busy. Users can sign in again straight after `signout-all`, so run it right before the restart.
