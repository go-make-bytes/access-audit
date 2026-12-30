# Changelog

Notable changes to this service, newest first, per release. This file is written for whoever
runs the service or integrates against it.

## v0.5.2

### Fixed

- **One request that goes away no longer costs the others their sign-in.** When the request that
  was fetching the authorization server's signing keys was cut off, the others could be answered `503` for up to 30
  seconds. The fetch now goes on without it, for 10 seconds at most.

### Changed

- **Only tokens typed as access tokens are taken** (`typ` `at+jwt`); an ID token with the right audience was taken
  before. **What to check:** that your authorization server types its access tokens so.
- **Signing keys that cannot be fetched are answered `503`,** no longer `401` as for a bad token.
- **The first answer to a token without a one-time value is no longer logged as a warning.** Those lines said
  `request error` for the normal start of a call; they are now at debug. An alert that counts them has to go.
- go-authbyte v0.58.0 (was v0.54.0), go-sec-events v1.6.0.

## v0.5.1

### Fixed

- **No error at each retention sweep where the database has no `verify_audit` schema.** The service now asks whether the
  schema is there, says once that the verify-evidence sweep is skipped, and sweeps as soon as the schema is added,
  without a restart. Where the schema is there it is swept as before, and a sweep that fails is still an error. Nothing
  to do.

### Security

- **A refused request is no longer written into the log.** A request the server refuses before it is routed (a space in
  its target, a header without a colon, a bad `Content-Length` and the like) was logged with its raw bytes: query,
  referrer, `Cookie` and `Authorization` included. That text now reads `[REDACTED]`.
  **What to do:** logs already written still hold it. Look for `error when reading request headers` and `contents:`,
  remove those lines or restrict who reads them, and treat tokens and cookies found there as exposed.

### Changed

- **go-platform-kit v1.20.0** (was v1.18.0).
- **The query of a request is no longer in the request log:** the access line and `url.full` carry the path alone, there
  is no `url.query`, and the referrer keeps its origin and path only. A dashboard or a search that reads a query from the
  request log finds nothing. Requests are handled as before, and traces are unchanged.
- **The start waits for secret files that are not there yet.** Every file named by a `<NAME>_FILE` variable has to exist
  and hold something before the configuration is read, for 30 seconds at most; `SECRET_FILE_WAIT` changes it and `0`
  turns it off. The variables waited for are named on standard error. A file that never comes is read as not set, as
  before, only half a minute later, so a deployment that only looks whether the container runs learns of a missing
  secret later. The `health` command never waits.

## v0.5.0

**The order of deployment** depends on whether the envelope service runs:

- **Without it:** this service first, then the services that take `go-gdpr-audit` v1.5.0. That library keeps a record
  until it is stored, so records can now arrive days or weeks after the access they describe.
- **With it:** the envelope service first (v0.6.1), then wait until its outbox is empty, then this service, on one day and
  not across the end of a month. An older envelope service names an invited person by their code, and this service
  refuses such a record: the producer then sets it aside in its outbox's `refused` folder, or loses it when the outbox is
  in memory.

### Changed

- **A person's code with its prefix is refused** in `data_subjects` (`422`), as a bare one already was: a kind of
  identifier that names a person (`PNO`, `IDC`, `PAS`, `TAX`, `TIN`, `EID`), a country and a hyphen, as in `PNOLV-…`.
  An organisation's code (`NTRLV-…`, `VATLV-…`) names no person and is stored as before. Records already stored do
  not change.
- **go-platform-kit v1.18.0.** In a logged address the values of `state`, `code`, `nonce`, `ticket`, tokens and other
  sign-in parameters read `[REDACTED]`; their names stay.
  A request's trace no longer carries the caller's address; the request log keeps it (`source.ip`).
- **A month is sealed 7 days after its end**, not at the first sweep after it. Set `ACCESS_AUDIT_CHECKPOINT_DELAY` to
  change it (`0` seals as before). Nothing changes in the database.
- **A record that arrives for a month already sealed is marked** in its stored seal. `GET /v1/verify?period=` then
  answers `ok: true` with the number in the new field `arrivedAfterSeal`, where it answered a mismatch. Months that
  took late records under an earlier release keep reading as mismatches.
- Going back to an earlier release: the marked records read there as failed seals.

## v0.4.0

### Changed

- **go-authbyte v0.50.0** (was v0.46.0): the proof check honours `X-Forwarded-Proto` and `X-Forwarded-Host` only from a proxy the service trusts (`REVERSE_PROXY_TRUSTED_IPS`, judged on the connection's own peer). A deployment behind a TLS-ending proxy must list that proxy there, or bound calls are refused with `invalid_dpop_proof`. golang.org/x/net v0.65.0 and golang.org/x/crypto v0.62.0. Built with Go 1.27.5.
- **Azugo v0.53.2** (was v0.50.2), with go-platform-kit v1.16.0 and go-authbyte v0.54.0. Behind a proxy, forwarded
  values (`X-Forwarded-For`, `-Host`, `-Proto`) are taken from the nearest `REVERSE_PROXY_LIMIT` proxies only
  (default 1): a deployment with more than one proxy in front must set it, and `0` now means none (it meant no limit).
  A proxy listed by address in `REVERSE_PROXY_TRUSTED_IPS` stays trusted after the client's address is read.
- **The trace span of an outgoing call is named by its method alone** (`GET`, was `HTTP GET`): a filter or dashboard
  that names the old form needs the new one.
- A request line that carries a fragment (`/path#part`) is refused with `400` before any handler runs.

## v0.3.0

### Changed

- **The service now runs on Go 1.27.4 and azugo v0.50.2**, with go-authbyte v0.46.0, go-platform-kit v1.13.0 and
  go-sec-events v1.3.0. Nothing about the configuration or the database changes.
- **Request bodies are held to the framework's limit:** a body over 4 MiB answers 413. That is the default; set
  `SERVER_MAX_REQUEST_BODY_SIZE` to change it. The access-record, legal-hold and verify-event bodies are each one
  small event, so no route needs more.

## v0.2.0

### Added

- **`ACCESS_AUDIT_STORE_DSN_FILE`.** The database connection string carries the role's password, so it can now be
  read from a file (for example one a secrets agent writes), as the seal key already can.
  `ACCESS_AUDIT_STORE_DSN`, when set, still wins, so an existing deployment changes nothing. If the file is named but
  missing or empty, the service refuses to start instead of falling back to the non-durable in-memory store, so a
  secrets agent that is late is waited for, not mistaken for "no database".

### Changed

- **Libraries updated, and the service now builds with Go 1.27.3:** azugo v0.40.2, go-authbyte v0.32.0,
  go-platform-kit v1.11.5 and go-sec-events v1.2.3, with the other dependencies at their current releases. Nothing
  about the API, the configuration or the database changes.

## v0.1.2

A security release. **The service now builds with Go 1.27.2**, and its libraries move to their Go
1.27.2 releases. Nothing about the API, the configuration or the database changes.

### Changed

- **Go 1.27.2** (was 1.27.0), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Go 1.27.2 and `golang.org/x/net` v0.60.0 fix
  vulnerabilities that this service's code reaches under 1.27.0: `govulncheck` found nine it calls,
  GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6612, -6613 and -6617, in `net/http`,
  `crypto/tls`, `net/textproto` and `golang.org/x/net`. Under the new set it finds none. **Rebuild
  the image to pick the fixes up**; an image built before this change still carries them.
- **Libraries:** `go-authbyte` → v0.29.1 (from v0.23.1), `go-platform-kit` → v1.11.4,
  `go-sec-events` → v1.2.2, azugo → v0.40.0, `fasthttp` → v1.75.0, plus 40 indirect modules with
  them. The go-authbyte releases in between add features this service does not use, with one visible
  change: when the authorization server refuses a token request, the error no longer repeats the
  server's answer, so a log line built from that error stops carrying it (the message is now
  `the token call responded <status>`). None of azugo v0.40.0's behaviour changes reaches this
  service: it sets no cookies, issues no redirects after a non-GET request, makes no outbound calls
  through azugo's HTTP client and implements no azugo cache.

### Notes

- The image build now caches Go modules and compiled packages between builds. The binary is built by
  the same command with the same flags; only the build's layer order and caches changed.
- CI's linter moved to golangci-lint v2.14.0. The earlier release cannot read Go 1.27.2's compiled
  standard library and stops before linting anything.
- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**; `govulncheck` reports **no
  vulnerabilities found**.

## v0.1.1

### Fixed — a version tag points at the signed image digest again

Publishing a release re-pointed the version tag by rewrapping the image manifest into a new
manifest list, which gave the tag a **different digest from the one the signature covers** — so
verifying the signature on a version tag failed. The retag is now a plain pull, tag and push, which
keeps the digest and therefore keeps the signature valid. Separately, a release published right
after a merge could race the branch build; the job now waits for the image to be published before
tagging.

**A version tag published before this needs one release re-publish** to be re-pointed at the signed
digest. Verifying the rolling `:develop` or `:latest` tag was never affected.

### Changed — the metrics endpoint no longer offers OpenMetrics

A scraper that asked for the OpenMetrics format by sending `Accept: application/openmetrics-text`
used to be answered in it, with the `# EOF` terminator that format requires. This service now
answers in the Prometheus text format whatever the scraper asks for, and writes no `# EOF`:

```http
GET /metrics
Accept: application/openmetrics-text

200 OK
Content-Type: text/plain; version=0.0.4; charset=utf-8
```

**The metric names, labels and values are unchanged**, so Prometheus — and anything else that
accepts the plain-text exposition format — needs nothing done. Two setups need a look: a scrape
configuration that *requires* the OpenMetrics content type, and a check that reads a missing
`# EOF` as a truncated scrape. Both need their expectation relaxed.

The endpoint itself is unchanged otherwise: still `/metrics` (or `METRICS_PATH`), still enabled by
default, and still answered only for trusted addresses (`METRICS_TRUSTED_IPS`, `127.0.0.1` by
default) — so if nothing scrapes this service, there is nothing to do. The change arrives from the
web framework this service is built on rather than from a change of its own, carried in with the
shared libraries below.

### Notes

- The shared libraries moved to their current releases — the auth client at v0.21.0 and the
  platform kit at v1.11.2 — which carried the web framework, the HTTP stack and the JOSE library up
  with them. No endpoint, field, error or setting of this service changed, and no configuration
  needs touching. The move also clears two published advisories in the cryptography library this
  service depends on; a third has no fix available yet and was already present before the move, and
  the vulnerability scanner reports nothing this service's own code can reach.

### Changed — the shared libraries move to their current releases

`go-platform-kit` v1.11.3, `go-authbyte` v0.23.1 and `go-sec-events` v1.2.1. No endpoint, field,
error or setting changes with them, nothing in your configuration needs touching, and this
service's own behaviour is unchanged. `go-authbyte` crosses v0.23.0 on the way, which adds a way to
tell a natural person's identity code from an organisation's — an addition to the library, not a
change to anything this service does. The Postgres driver `pgx/v5` moves to v5.11.0 in the same
pass.

## v0.1.0

Initial code.

The GDPR personal-data-access audit sink as first released: the synchronous service other
services call to record who accessed whose personal data, when, and on what lawful basis.
Producers post one access-record envelope per data touch; the service seals it into an
append-only, subject-indexed store that can answer accountability queries, data-subject
access requests, and tamper-evidence checks. MIT.
