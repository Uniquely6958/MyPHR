# MyPHR

A lightweight, self-hosted personal health-record MVP written in Go. The application uses the Go standard library, an embedded HTML/CSS and vanilla-JavaScript interface, and one encrypted local data file; it has no database server, frontend framework, or third-party Go modules.

## Run with Docker or Podman Compose

Create and securely store a 32-byte encryption key before the first run:

```sh
export PHR_ENCRYPTION_KEY="$(openssl rand -base64 32 | tr -d '=\n')"
docker compose up --build
```

Use `podman compose` in place of `docker compose` where available. Open <http://localhost:8080>. Keep the exact key outside the container and back it up separately from the encrypted data volume. If the key is lost, the records cannot be recovered. The first account can be created through the registration form; additional accounts may also register.

Set `ALLOW_REGISTRATION=false` in the environment (or in your Compose `.env`) to hide account creation and reject registration requests. It defaults to `true`. Existing users can still sign in when registration is disabled.

## Run bare metal

Install a currently supported Go release (the module requires Go 1.22 or later), generate and export a key as above, then:

```sh
go build -o myphr .
ADDR=:8080 DATA_DIR=./data ./myphr
```

The database is written to `DATA_DIR/records.enc`, encrypted with AES-256-GCM, using an atomic replace and restrictive file permissions. Bare-metal mode binds to localhost by default; set `ADDR=:8080` only when you have secured the listener. Set `COOKIE_SECURE=true` when TLS is terminated by a trusted reverse proxy (also export it before starting Compose); otherwise the cookie's Secure flag follows the direct TLS connection. Do not expose the HTTP listener directly to the public internet. Configure HTTPS, backups, host access controls, and firewalling at deployment time.

## MVP features

- Account registration/login, random UUID share IDs, request/accept/reject/revoke sharing, and read-only access to accepted records.
- Active and archived problems with tags and timestamped symptom updates.
- Doctor profiles with editable contact details, visits linked to a doctor and problems, and doctor-specific visit history.
- Tests with one-to-three-level parameter paths, values, units, reference ranges, and problem/visit associations.
- Medicines with a repeat schedule, dose times, date range, weekly weekdays or monthly dates, and a computed total number of scheduled doses.
- Weekly and monthly calendar grids for doctor visits, scheduled tests, and medicine doses, with a popup for scheduling and day-level event details. Color-coded dots track upcoming, completed, and missed events; click an incomplete event to mark it completed.

The `/api` endpoints use JSON and require an authenticated cookie. Mutating requests require the `X-CSRF-Token` returned at login/registration or by `/api/me`. The web UI obtains this automatically.

## Important limitations

This is an early MVP, not a clinically validated product. It does not provide medical advice, audit logs, recovery workflows, a database migration system, encrypted backups, or multi-instance coordination. The local encrypted JSON store serializes writes in one process and is intended for a single application instance. The app does not yet support editing or deleting all record types, importing/exporting records, automatic reminders, or complete longitudinal graphs. Have qualified security and clinical reviewers assess it before using it for real patient records, and maintain tested, access-controlled backups.
