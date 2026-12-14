# DomainPosture

DomainPosture 4.1.5 is a focused domain-health dashboard. It combines email posture checks and report analysis with public and origin SSL/TLS certificate monitoring, on-demand DNS and network lookups, scheduled registration monitoring, and optional DNS change alerts. Each domain can enable only the review sections that apply to it, and the Domain Score includes only checks from enabled scored sections.

The application evolved in place from MailPosture. Existing domains, settings, report data, ParseDMARC configuration, OpenSearch data, snapshots, and Docker volumes remain usable. Some legacy internal names are intentionally retained where renaming them would risk data loss; see [Upgrading from MailPosture](#upgrading-from-mailposture).

## What it checks

- SPF, DKIM, DMARC, BIMI, MTA-STS, and TLS reporting DNS and policy controls
- DMARC aggregate and optional failure-report data from OpenSearch
- SMTP TLS report data from OpenSearch
- Live MX SMTP reachability, greeting, STARTTLS, certificate trust, and relay behavior
- Limited IP and domain reputation signals
- On-demand DNS, TLS-RPT, reputation, DNSSEC, RDAP registration, SRV, HTTP/HTTPS, ASN ownership, and restricted TCP-port lookups
- Optional monitoring and Discord notification for confirmed DNS record changes
- Public HTTPS certificates resolved through normal DNS
- Optional origin HTTPS certificates reached at a specific IPv4 or IPv6 address while using the domain for SNI and hostname validation

The dashboard translates those checks into **Healthy**, **Needs Attention**, and **Critical** states and a 0–100 Domain Score. It is not a general-purpose infrastructure monitoring system.

## Architecture

DomainPosture remains a small Node.js service with a static browser interface. Settings and operational state are JSON files under `/data`; there is no SQL database. ParseDMARC and OpenSearch remain separate services. This is intentional: each service has a different lifecycle, data boundary, health check, and update schedule. Bundling them into the DomainPosture image would couple upgrades, enlarge the application container, and make database recovery or rollback harder. The standalone Compose file keeps the services together as one deployable stack while retaining the official [OpenSearch Docker deployment](https://docs.opensearch.org/latest/install-and-configure/install-opensearch/docker/) and [ParseDMARC image](https://domainaware.github.io/parsedmarc/installation.html) as separate containers.

Two Compose configurations are included:

- `docker-compose.yml` connects DomainPosture to existing ParseDMARC and OpenSearch services.
- `compose.standalone.yml` runs DomainPosture, the official ParseDMARC image, and OpenSearch together.

The container includes `ssl-watch` v1.17.2 as `/usr/local/bin/ssl-watch`. It is copied from the upstream image in a multi-stage build. The final Alpine image installs the CA trust store and verifies that the executable is present during the build. `ssl-watch` remains a short-lived CLI process; no extra daemon or privileged container is introduced.

## Certificate monitoring

Each domain has these settings in the existing Add/Edit Domain dialog:

- **Domain certificates** section switch — controls whether certificates contribute to the score
- **Check Public Certificate** — enabled by default
- **Check Origin Certificate** — disabled by default
- **Origin IP** — shown and required only when origin checking is enabled

At least one certificate path must be enabled while the Domain certificates section is on. Domain names and IPv4/IPv6 addresses are validated in the browser and again on the server.

### Public and origin checks

The public path uses normal DNS resolution:

```text
ssl-watch -domain example.com -port 443 -output json -fingerprint
```

The origin path connects to the configured IP while retaining the domain for both SNI and hostname verification:

```text
ssl-watch -domain example.com -port 443 -ipaddr 192.0.2.10 -servername example.com -output json -fingerprint
```

TLS verification is not disabled. The app invokes the executable directly with an argument array, never through a shell, and does not accept arbitrary CLI options.

Public and origin results are cached and stored independently. The dashboard shows the check type, status, expiration, remaining days, issuer, IP used, and check time. Technical details include the common name, subject, SANs, fingerprints, validity dates, chain result, TLS version, cipher, last successful check, and a bounded error message.

Statuses are:

| Certificate condition | Display state | Score credit |
|---|---:|---:|
| Valid, more than 30 days | Good | 1.00 |
| Valid, 15–30 days | Needs attention | 0.80 |
| Valid, 8–14 days | Urgent | 0.55 |
| Valid, 0–7 days | Critical | 0.25 |
| Check failed | Check failed | 0.40 |
| Expired or invalid | Expired / Invalid | 0.00 |

The warning threshold is configurable from 7 to 365 days. The default is 30 days; 14-day and 7-day milestones remain fixed.

DNS failures, timeouts, refused connections, invalid JSON, and missing executables become **Check failed** results. An untrusted chain, name mismatch, or not-yet-valid certificate becomes **Invalid** when reported by ssl-watch. Errors are returned as data and do not expose stack traces in the interface.

## Domain Score

The previous scoring model gave every displayed posture check equal weight: Healthy, Informational, or Ignored received full credit; Warning received 0.55; and Critical received 0. The score was the average credit scaled to 100.

Version 3.1 keeps equal weighting among enabled components and adds six independent per-domain sections: Domain certificates, Additional TLS endpoints, Mail hosting and SMTP probes, DKIM selectors, Mail security review exceptions, and BIMI review exceptions. A disabled section runs no checks and contributes nothing to the score. Existing domains migrate with all six sections enabled, preserving their prior checks and score inputs.

All enabled public and origin certificate paths are consolidated into one `SSL/TLS certificates` component, and that component uses the worst enabled path's credit from the table above. A disabled certificate path has no effect. If Domain certificates is the only enabled section, that certificate component is the entire score. BIMI and missing-MTA-STS ignore exceptions keep their existing full-credit weighting while their sections are enabled.

With ten healthy existing components plus the certificate component, representative scores are:

| Worst enabled certificate state | Domain Score |
|---|---:|
| Good | 100 |
| 20 days | 98 |
| 10 days | 96 |
| 5 days | 93 |
| Expired or invalid | 91 |

The certificate card shows each enabled path separately so the reason for any score reduction is visible.

## Scheduling and Check Now

The existing application refresh scheduler remains authoritative. The default application refresh is every 15 minutes. Certificate results have their own six-hour freshness interval (`360` minutes), so ordinary refreshes reuse stored results until they are due. SMTP probes have a separate 30-minute per-MX cooldown. Results for a shared MX host are reused across domains, and DomainPosture permits at most two live SMTP probes at once.

**Check Now** on a domain runs every enabled check for that domain and forces all its enabled certificate paths to run immediately. SMTP probes still honor their cooldown and 421 backoff so repeated clicks cannot create a connection burst. The global refresh action also forces certificate checks. Normal page rendering only reads the current snapshot and never runs ssl-watch synchronously.

The certificate interval and SMTP probe cooldown can be changed under **Settings → General → Monitoring behavior**. When an MX server returns SMTP `421`, DomainPosture reports the probe as temporarily rate limited, draws no TLS or relay conclusion, and applies exponential backoff with jitter before trying that host again.

Saving Settings validates and writes the settings, secrets, and generated ParseDMARC configuration before confirming success. The OpenSearch snapshot-policy update and full monitoring refresh then continue in the background instead of keeping the **Save settings** button in its Saving state while network operations complete.

## Lookup Center and DNS change monitoring

The **Lookup Center** at `/tools` provides a lookup-type menu. The existing overview accepts a fully qualified host name or an IP address. Host-name overviews show standard DNS records, validate the domain's TLS-RPT record, and run the existing limited reputation checks for the host and its resolved public IP addresses. IP overviews show PTR records and reputation results. Private, loopback, link-local, multicast, and documentation IP addresses are not submitted to DNS blocklists.

The additional tools run only when selected:

- **DNSSEC validation** uses Google Public DNS over HTTPS and reports its authenticated-data result with returned DNSKEY and DS records.
- **Domain registration (RDAP)** uses IANA's RDAP bootstrap registry and the applicable registry's HTTPS RDAP service to show public registrar, status, date, and name-server fields.
- **SRV record** resolves a complete service name such as `_sip._tcp.example.com` through the configured DNS resolver.
- **HTTP/HTTPS diagnostics** sends HEAD requests directly to the public endpoints, follows up to three standard-port redirects, and reports status, timing, and selected security headers without downloading page content.
- **ASN and IP ownership** uses Team Cymru's community DNS service to map public addresses to their BGP origin ASN, prefix, and registry data.
- **TCP port connectivity** opens one connection to a selected allowlisted port and immediately closes it without sending application data. It does not accept arbitrary ports or connect to private, reserved, or documentation addresses.

The Lookup Center explains the provider or direct connection used before each selected lookup. Selecting and running DNSSEC, RDAP, or ASN lookup sends the entered public target to the named service; web and TCP tools connect directly to the entered public destination.

Reputation results are limited to the providers built into DomainPosture. A provider timeout, refusal, or policy restriction is reported as unavailable and is never treated as a clean result. Lookup results are cached for five minutes, simultaneous identical requests are combined, and each client address is limited to 20 lookup requests per minute.

DNS change monitoring is configured separately for each domain in **Settings → Domains**. It supports A, AAAA, CNAME, MX, NS, SOA, and TLS-RPT records. Switching monitoring off preserves the saved record list. Monitoring is intentionally non-scored: its results and availability never change the Domain Score.

The first successful observation establishes a baseline and sends no notification. By default, DomainPosture requires the changed value to appear in two consecutive checks before accepting it and sending one Discord notification. The confirmation count is configurable under **Settings → General → Monitoring behavior**. A and AAAA answer order and TTL changes are ignored; SOA monitoring compares the serial number. Disabling a monitor clears its transition state, so re-enabling it establishes a new baseline.

These checks follow the DNS definitions in [RFC 1035](https://www.rfc-editor.org/info/rfc1035/) and TLS reporting record format in [RFC 8460](https://www.rfc-editor.org/info/rfc8460/). DNSSEC validation uses the [Google Public DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json), registration discovery uses the [IANA RDAP bootstrap registry](https://www.iana.org/assignments/rdap-dns/rdap-dns.xhtml), and ASN mapping uses [Team Cymru's IP-to-ASN service](https://www.team-cymru.com/ip-asn-mapping). DNS blocklist access can be restricted by provider policy; see the [Spamhaus DNSBL usage requirements](https://www.spamhaus.org/faqs/dnsbl-usage/).

## Registration monitoring and Renewals

The **Renewals** page lists published registration expirations separately from the
expiration of live public, origin, and additional TLS endpoint certificates. Known
dates appear earliest first, followed by unavailable dates. A passed RDAP date
identifies the published deadline. Confirm the registration and auto-renew status
with your registrar.

DomainPosture reuses the Lookup Center’s RDAP implementation. It obtains the
registry service from IANA and sends the monitored hostname to the applicable
public RDAP service. When the service returns a parent registration for a monitored
subdomain, both names appear in the table. The page shows the registrar, registry
status, source, and last successful lookup. Missing dates are shown as unpublished
and failed lookups keep the previous result visible with a freshness notice.

Registration checks run during normal refreshes, with up to 12 due lookups per
refresh and three at a time. Successful lookups are due again after 24 hours and
failed lookups retry after an hour. **Check Now** on a domain also rechecks its
registration. Registration data and alert history persist in application state.
Registration results are outside the Domain Score.

With Discord notifications configured, registration alerts are enabled by default
and have their own switch under **Settings → General → Discord notifications**.
Alerts cover the 30-, 14-, and 7-day milestones, passed expiration dates, changes
to a known registrar, and newly observed client or server holds. A first lookup can
alert on a registration already near expiration or on hold.

Under **Settings → Domains**, edit a monitored domain to record its owner, registrar
account label, auto-renew status, and optional fee and currency. These fields
are maintained locally. The 30-, 60-, and 90-day forecasts total known fees by
currency using published registration dates. The forecast counts a shared
parent registration once and prefers the parent’s own entry when monitored.

Use **Export CSV** to save the filtered registrations list. To add domains or
update renewal details, import a CSV with a `domain` header and optional columns
`owner`, `registrar_account`, `auto_renew`, `fee`, and `currency`. Exported
registration lookup columns are informational when reimported. Omitted columns
preserve existing values and blank cells clear them. The import keeps existing
domain check configurations.

Create a calendar link under **Subscribe to renewal dates**. Subscribe in
Apple Calendar or another client with the generated URL. The feed includes
known registration and TLS certificate expiration dates. Replacing or
disabling the link invalidates the old URL. Treat the URL as a credential.
If the calendar client cannot authenticate at your reverse proxy, configure
access for the tokenized calendar route only, keeping the app and API behind
your normal authentication.

## Discord notifications

Enter the webhook under **Settings → General → Discord notifications**. DomainPosture stores it with the report-mailbox password in an authenticated AES-256-GCM envelope at `/data/secrets.json` and never returns its value to the browser. After it is saved, the URL field is hidden; select **Change webhook URL** to replace it. Select **Test notification** to verify that Discord accepts a message from the saved or environment webhook.

Create the encryption key under **Settings → General → Secrets encryption**. DomainPosture generates a cryptographically random 32-byte key, shows it once, and stores a protected working copy at `/data/.domainposture-secrets-key`. Save the displayed recovery key in 1Password or another secure password manager. If a legacy plaintext `secrets.json` exists, creating the key encrypts it immediately. DomainPosture-managed keys can be rotated from the same panel; saved passwords and webhooks are decrypted with the current key and immediately re-encrypted with the new key. Save the new one-time recovery key. Keep the previous recovery key only while you still need to restore backups encrypted with it, then retire it according to your retention policy. Keys mounted through Docker or supplied by an environment variable remain read-only to DomainPosture and must be rotated in that deployment system.

The managed key is the simplest deployment option, but its working copy is backed up with the encrypted data. This protects against casual disclosure of `secrets.json`; it does not protect secrets from someone who obtains the entire `/data` volume. Advanced deployments can instead mount a [Docker Compose secret](https://docs.docker.com/compose/how-tos/use-secrets/) at `/run/secrets/domainposture_secrets_key` or set `DOMAINPOSTURE_SECRETS_KEY_FILE` to another container path. An external key takes precedence over the managed key and provides stronger separation.

For deployments that manage secrets outside the application, the environment variable remains supported as a fallback:

```text
DOMAINPOSTURE_DISCORD_WEBHOOK=https://discord.com/api/webhooks/...
```

Only HTTPS Discord webhook URLs with an approved Discord host and `/api/webhooks/<id>/<token>` path are accepted. A webhook saved through Settings takes precedence over the environment fallback. The URL is never returned by the API, placed in HTML, or written to logs; the Settings screen reports only whether it is saved in DomainPosture, supplied by the environment, or not configured.

Notification controls are available in Settings for:

- all Discord notifications
- certificate notifications
- the certificate warning threshold
- domain Needs Attention notifications
- confirmed DNS record change notifications

Notification state is persisted in `/data/domainposture-state.json`. Public and origin paths have independent state. DomainPosture sends one certificate message when a path first crosses the 30-day, 14-day, or 7-day milestone, or becomes expired, invalid, or unavailable. It does not repeat the same state on later scans. A return to a non-actionable state sends one recovery message and resets the milestone sequence for the next certificate.

The existing domain status is reused for domain notifications. A transition from Healthy to Warning or Critical sends one **Domain Needs Attention** message with the score and actionable checks. Remaining in that state does not send duplicates. Returning to Healthy sends one **Domain Recovered** message.

The first observed state establishes a baseline and does not generate an alert storm after an upgrade.

## Installation

### Prepare the environment

Copy the example without committing the resulting secret file:

```sh
cp env.example .env
```

Set at least the image and OpenSearch values appropriate to the selected Compose file. For the standalone stack, set `ROOT`, `OPENSEARCH_PASSWORD`, and `OPENSEARCH_INITIAL_ADMIN_PASSWORD` to deployment-specific values.

### Existing report services

```sh
docker compose -f docker-compose.yml pull
docker compose -f docker-compose.yml up -d
```

This configuration joins the existing external `monitoring` and `proxy` networks. Override `MONITORING_NETWORK` or `PROXY_NETWORK` when those network names differ.

### Standalone stack

```sh
docker compose -f compose.standalone.yml pull
docker compose -f compose.standalone.yml up -d
```

The standalone stack has a private backend network and joins only the external proxy network. Port 8080 is exposed to the Docker networks but is not published to the host. Keep authentication and TLS termination at the reverse proxy; DomainPosture does not include its own login.

After deployment, open Settings and create the secrets encryption key. Save the one-time recovery key in a secure password manager. Then add domains and DKIM selectors, configure optional origin certificates, and save. For the standalone stack, also configure the report mailbox. ParseDMARC reloads automatically when its generated configuration changes.

## Environment variables

The web interface manages domains, certificate paths, report history, refresh intervals, notification switches, the Discord webhook, mailbox options, and most OpenSearch settings. The OpenSearch password and storage locations remain deployment environment variables.

| Variable | Purpose |
|---|---|
| `DOMAINPOSTURE_IMAGE` | DomainPosture container image |
| `DOMAINPOSTURE_SECRETS_KEY_FILE` | Optional container path to an externally mounted encryption key; defaults to `/run/secrets/domainposture_secrets_key` |
| `DOMAINPOSTURE_SECRETS_KEY` | Optional direct key value for a deployment secret manager; a file mount is preferred because environment values are easier to expose accidentally |
| `DOMAINPOSTURE_MANAGED_SECRETS_KEY_FILE` | Optional override for the managed key path; defaults to `/data/.domainposture-secrets-key` |
| `DOMAINPOSTURE_DISCORD_WEBHOOK` | Optional Discord webhook fallback when none is saved in Settings |
| `SMTP_PROBE_COOLDOWN_MINUTES` | Default per-MX live-probe cooldown; defaults to 30 and can be changed in Settings |
| `SMTP_PROBE_CONCURRENCY` | Maximum simultaneous live SMTP probes; defaults to 2 |
| `SMTP_PROBE_BACKOFF_MINUTES` | Initial backoff after SMTP 421; defaults to 15 |
| `SMTP_PROBE_MAX_BACKOFF_MINUTES` | Maximum SMTP 421 backoff; defaults to 240 |
| `DOMAINPOSTURE_SETTINGS_PATH` | Optional standalone host path mounted at `/data` |
| `DOMAINPOSTURE_DATA_VOLUME` | Optional Docker volume name for `/data` in the lightweight stack |
| `OPENSEARCH_URL` | Existing OpenSearch URL |
| `OPENSEARCH_INDEX` | DMARC aggregate index pattern |
| `OPENSEARCH_FAILURE_INDEX` | Optional DMARC failure/RUF index patterns |
| `OPENSEARCH_SMTP_TLS_INDEX` | SMTP TLS report index pattern |
| `OPENSEARCH_USERNAME` | OpenSearch user |
| `OPENSEARCH_PASSWORD` | OpenSearch password secret |
| `OPENSEARCH_VERIFY_TLS` | Verify HTTPS OpenSearch certificates |
| `OPENSEARCH_INITIAL_ADMIN_PASSWORD` | Standalone OpenSearch administrator secret |
| `ROOT` | Parent directory for standalone persistent data |
| `OPENSEARCH_DATA_PATH` | Optional existing OpenSearch data path |
| `OPENSEARCH_SNAPSHOT_PATH` | Optional existing snapshot repository path |
| `PROXY_NETWORK` | Existing reverse-proxy Docker network |
| `MONITORING_NETWORK` | Existing monitoring Docker network for the lightweight stack |
| `SERVICE_LOGS_ENABLED` | Enable bounded, redacted service-log views when matching read-only mounts exist |
| `OPENSEARCH_VERSION` | Standalone OpenSearch image tag; pin an explicit tested version for controlled updates |
| `PARSEDMARC_VERSION` | Standalone ParseDMARC image tag; pin an explicit tested version for controlled updates |

Runtime overrides used mainly for development are `PORT`, `APP_VERSION`, `SSL_WATCH_PATH`, `DOMAINPOSTURE_SETTINGS_FILE`, `DOMAINPOSTURE_SECRETS_FILE`, `DOMAINPOSTURE_STATE_PATH`, and `PARSEDMARC_CONFIG_PATH`.

Deprecated `MAILPOSTURE_IMAGE`, `MAILPOSTURE_DISCORD_WEBHOOK`, `MAILPOSTURE_SETTINGS_PATH`, `MAILPOSTURE_DATA_VOLUME`, `MAILPOSTURE_DEPLOYMENT_MODE`, and `MAILPOSTURE_LOG_PATH` remain accepted as fallbacks. Prefer the `DOMAINPOSTURE_` names for new deployments.

## Upgrading from MailPosture

1. Back up the existing `/data` volume or `${ROOT}/mailposture` directory and the OpenSearch snapshot repository.
2. Do not delete or recreate Docker volumes, OpenSearch data, or the report mailbox.
3. Pull or build the DomainPosture 4.1.5 image.
4. Keep the existing `mailposture_data` volume or legacy host path during the first upgrade. The supplied Compose defaults do this automatically.
5. Remove `DOMAINPOSTURE_SECRETS_KEY_FILE` and the Compose `secrets` mount unless you intend to keep using an external key. Then start the updated stack.
6. Open Settings, create the secrets encryption key, and save the displayed recovery key in a secure password manager.
7. Replace product-specific environment variables with their `DOMAINPOSTURE_` equivalents when convenient; the old names remain fallbacks.
8. Save Settings, then confirm `/healthz`, **System Status**, the saved domain list, report counts, and a manual certificate check.
9. Configure origin certificate paths only after confirming their intended IP addresses.

Settings are normalized to schema 12 when loaded. Existing domain and report settings are preserved, and existing installations receive a 30-minute SMTP probe cooldown. Every existing domain receives all six check sections enabled, public certificate monitoring enabled, origin monitoring disabled unless those settings already exist, and DNS change monitoring disabled until it is explicitly configured. Saving Settings writes the normalized schema atomically.

The Compose project and service keys, default standalone paths, snapshot repository name, internal ParseDMARC runtime path, internal OpenSearch policy name, compatibility network aliases, and named diagnostic volumes still contain `mailposture`. They are deliberately retained so Compose can recreate the existing service in place and reuse its data. The container name, primary network alias, user-facing branding, preferred environment variables, package metadata, and new files use DomainPosture.

Rollback is to stop the 4.1.5 containers, restore the pre-upgrade `/data` backup, and restart the prior image. Preserve the 3.1 encryption key even after rollback so encrypted secrets can be recovered later.

## Data and privacy

- `/data/settings.json` stores application configuration.
- `/data/secrets.json` stores the report-mailbox password and optional Discord webhook in an AES-256-GCM authenticated-encryption envelope with restrictive file permissions.
- `/data/.domainposture-secrets-key` stores the protected working copy created through Settings. Keep the one-time recovery copy outside this volume.
- Advanced deployments can use `/run/secrets/domainposture_secrets_key` instead, keeping the active key separate from `/data`.
- `/data/domainposture-state.json` stores certificate cache and notification transition state, including DNS-monitor baselines and pending confirmed changes.
- ParseDMARC writes normalized reports to OpenSearch and controls mailbox archive/delete behavior.
- DomainPosture shows RUF counts but intentionally does not display potentially sensitive report samples.
- SMTP relay probes use reserved example addresses, stop before `DATA`, and never send message content.
- BIMI SVGs are validated and served through a sandboxed same-origin response.
- Service log views use a fixed service list, bounded reads, and redaction as defense in depth. Review logs before sharing them.

The application writes settings, operational state, generated ParseDMARC configuration, logs when enabled, and OpenSearch snapshot policy configuration. It does not modify DNS. The container uses a read-only root filesystem, drops Linux capabilities, has no Docker socket, and uses `/data` as its writable application mount.

## Scheduled encrypted application exports

DomainPosture can publish portable encrypted exports in `/data/backups`, which is
`domainposture/backups` when your host DomainPosture directory is mounted at `/data`.
This is opt-in and does not change the permissions of live application files.
DBackup can collect only this directory instead of trying to read protected live files.

In **Settings → General → Application backups**, choose **Create backup password**.
DomainPosture generates a random 32-byte password, shows it once with a copy button,
and keeps an owner-only working copy at `/data/.domainposture-backup-password`.
**Remember to save in 1Password.** The generated password is never returned by the
settings API and its working copy is never included in application exports.

Enable scheduled backups, choose the daily UTC hour (0–23; default 2), set exports
to keep (1–365; default seven), and save settings. No separate secret-file mount is
needed for managed passwords. Creating a password does not itself enable backups.
Choose **Rotate backup password** to generate and display a replacement. Existing
exports retain their old password; keep previous passwords in 1Password until the
exports using them have expired. Rotation does not re-encrypt previous exports.
If the working copy is lost, recover it from 1Password rather than generating a
replacement when you need the old password. Raw backups of the entire `/data`
directory include the working password; protect them separately. Configure DBackup
to collect only `/data/backups` when relying on password separation.

The optional **External backup password (advanced)** field preserves support for
existing externally mounted password files. A saved external path takes precedence;
DomainPosture will not create or rotate that external password. Leave the field
blank to use the managed password. Changing the source requires saving settings.
External passwords must contain 20–1024 bytes, be readable by the application user,
and remain outside the backup collection directory. The settings store only their
path. A managed-file path override, `DOMAINPOSTURE_MANAGED_BACKUP_PASSWORD_FILE`,
is available for native deployments and testing; it must remain outside the exports
folder. Backups remain controlled through Settings, not the former enablement,
password-file, hour, or retention environment variables.

Exports run when enabled or reconfigured, at application startup when enabled, and
daily at the selected UTC hour, with no external scheduler or ACL tools. Unrelated
settings saves do not trigger another export. Disabling backups cancels future
runs and waits for an in-progress export to finish. Startup and reconfiguration
exports count toward retention. Missed runs while stopped are not replayed. Native
deployments can set `DOMAINPOSTURE_BACKUP_DIR`; Docker Compose uses `/data/backups`.

The application key (`.domainposture-secrets-key`) encrypts saved application
secrets. It does **not** encrypt `.dpbackup` exports. Exports use the independent
backup password because they include a recovery copy of the application key.

Each `.dpbackup` contains settings, saved secrets, available operational state,
available generated ParseDMARC configuration, and the effective secrets recovery
key, including an external key when configured. A present DomainPosture log is
included up to its final 1 MiB; `log_truncated` records whether earlier bytes were
omitted. Missing optional files are listed in the encrypted manifest. Settings must
exist, so save the initial settings before expecting a successful export.

Exports serialize with application writes to avoid capturing half of a settings
save or managed key rotation. They are compressed and authenticated with AES-256-GCM;
a fresh salt and nonce are generated for each export and the password key is derived
with scrypt (N=32768, r=8, p=1). Only ciphertext is written to the backup directory.
A successful export is authenticated before publication; older exports are removed
only after publication. Only filenames matching the application's export pattern
are considered for retention. Temporary files are not backups; configure DBackup
to select `*.dpbackup` and ignore `*.tmp`.

Encrypted exports use mode `0644` and newly created backup directories use `0755`,
allowing DBackup UID 1002 to read them without access to live secrets. Existing
ancestor/directory permissions or platform ACLs may still require a one-time
read/traverse grant on the backup directory. On systems without POSIX modes, use the
platform's directory permissions. The export password must remain inaccessible to
backup readers: it decrypts both the saved secrets and their recovery key. Retain
old passwords in 1Password while older exports still need them.

The export does **not** include the backup password or its working file, deployment `.env`, Compose
files, arbitrary environment variables, OpenSearch report indexes, or OpenSearch
snapshots. Preserve deployment configuration securely and back up OpenSearch with
its snapshot workflow. Generated `config.ini` includes plaintext service passwords
inside the encrypted export. Live files remain owner-only. Export input is limited
to 16 MiB per configuration/state file and a 64 MiB JSON payload; exceeding these
limits produces a reported failure rather than a partial export.

### Recover an application export

Keep a copy of `backup.js` with your recovery documentation. It uses only built-in
Node.js modules (Node.js 20 or later) and works without the running application.
Use the matching password file and a **new, nonexistent output directory**:

```sh
node backup.js recover /backups/example.dpbackup /secure/backup-password /restore/domainposture
```

Recovery authenticates the archive before extracting any files, refuses an existing
output directory, and writes recovered files owner-only. Test recovery in a separate
location before relying on the backup. Inspect the encrypted manifest through the
export's recovery code if you need missing-file or log-truncation details.

For a live restore, stop DomainPosture and the collector, preserve the existing data,
and copy the recovered files into `/data` with ownership matching the application
user. Restore external secrets keys to their separately mounted location, or remove
the external-key override and use the recovered managed key; environment/external
keys take precedence over the managed key. Restore deployment credentials and
OpenSearch separately. Restart and verify settings, secret availability, and report
collection. Roll back by stopping the services and restoring the preserved data and
deployment configuration. No automatic live restore is performed.

### Domain check history

DomainPosture writes one JSON line per scan to `/data/logs/checks/YYYY-MM-DD.jsonl`
using UTC dates. These files survive container restarts and keep at least the last
72 hours of scans. Each scan removes daily files whose entire day is older than
72 hours. History starts with the first scan after upgrading and is independent
of the service log setting. The files contain check summaries, SPF lookup errors,
and certificate attempt timestamps and errors. A cached certificate result is
marked so it can be distinguished from a fresh probe.

To inspect the current UTC day's scans from the Docker host:

```sh
docker exec domainposture sh -c 'cat "/data/logs/checks/$(date -u +%F).jsonl"'
```

## Health and troubleshooting

`GET /healthz` returns the application version and process health. **System Status** checks storage, encrypted secret availability, the ssl-watch executable, OpenSearch, report indexes, generated ParseDMARC configuration, and the collector heartbeat.

If a certificate check fails:

1. Open **System Status** and confirm `/usr/local/bin/ssl-watch` is available.
2. Confirm the container has outbound TCP access to port 443 and a current CA trust store.
3. For a public check, verify the domain resolves from inside the container.
4. For an origin check, verify the IP is correct and accepts TLS on 443 for the configured SNI name.
5. Do not disable verification to hide a chain or hostname problem.
6. Select **Check Now** after correcting the issue.

If Discord is not sending messages, confirm Settings reports a saved or environment webhook, the notification switches are enabled, and the container can reach Discord. Existing actionable states do not alert immediately after an upgrade because the first scan establishes the deduplication baseline.

If an SMTP transcript contains `421 4.4.5 Too many SMTP connections from this host`, wait for the displayed next-probe time rather than repeatedly selecting **Run checks**. DomainPosture reuses the result during the cooldown and increases the backoff after repeated 421 responses. If the condition persists, check for other monitoring services sharing the same public or NAT address before changing the mail server’s limits.

## Development and verification

```sh
npm test
node --check server.js
node --check ssl-monitor.js
node --check public/app.js
```

The test suite covers settings migration, section-controlled scoring, public/origin argument construction, encrypted secret round trips, managed-key rotation and interrupted-rotation recovery, SMTP concurrency, shared-MX deduplication, cooldown and 421 backoff, DNS normalization and caching, TLS-RPT lookup validation, DNS change confirmation and notification state, input rejection, JSON normalization, distinct cached paths, status thresholds, forced and scheduled-cache behavior, Discord webhook validation, precedence, test delivery, notification milestones, recovery, UI wiring, container module inclusion, and existing email posture behavior.

The integration follows the current upstream [ssl-watch documentation](https://github.com/idesyatov/ssl-watch) and pins version 1.17.2. Its MIT attribution is retained in `THIRD_PARTY_NOTICES.md`. The project uses semantic versioning; the current DomainPosture release is `4.1.5`.

## Repository rename

The repository was renamed in place from `TechJedi51/mailposture` to `TechJedi51/domainposture`. GitHub redirects the former repository URL, but existing local clones should update their `origin` URL explicitly. The image workflow derives its GHCR name from the repository slug, so future releases publish `ghcr.io/techjedi51/domainposture`.
