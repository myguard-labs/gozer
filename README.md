# gozer

[![CI](https://github.com/myguard-labs/gozer/actions/workflows/ci.yml/badge.svg)](https://github.com/myguard-labs/gozer/actions/workflows/ci.yml)
[![Release](https://github.com/myguard-labs/gozer/actions/workflows/release.yml/badge.svg)](https://github.com/myguard-labs/gozer/actions/workflows/release.yml)

gozer is an HTTP server that looks a mail up in three spam networks at once:
[DCC](https://www.dcc-servers.net/dcc/), [Razor](https://razor.sourceforge.net/)
and [Pyzor](https://github.com/SpamExperts/pyzor). Your mail filter posts the raw
message to `/check` and gets one JSON answer.

The usual way to ask these networks is to start a C, a Perl and a Python program
for every message. gozer has all three clients built in as Go libraries, so it
starts nothing. It is one binary of about 9 MB that needs no Perl, Python or
`/var/dcc`.

```text
 mail filter ── POST /check + token ──▶ gozer :8077 ─┬─ gdcc  ── DCC
             ◀──────── JSON ──────────               ├─ gazor ── Razor
                                                     └─ gyzor ── Pyzor
```

A network that is down adds nothing to the verdict. The other two still answer,
and gozer stays healthy.

To use it with rspamd, SpamAssassin or Dovecot, start at
[rspamd-dcc-razor-pyzor](https://github.com/myguard-labs/rspamd-dcc-razor-pyzor).
That repository has the Docker image, the plugins and the install steps.

## Quick start

```sh
export GOZER_TOKEN=$(openssl rand -hex 32)
gozer serve --host 127.0.0.1 &
sleep 1

curl -s --data-binary @message.eml -H "X-DRP-Token: $GOZER_TOKEN" \
  http://127.0.0.1:8077/check
# {"dcc":{"action":"unknown","bulk":0},"razor":{"hit":false},"pyzor":{"count":0,"wl":0}}
```

Use `--data-binary`. Plain `-d` strips the newlines, and then you are asking about a
different message.

## Install

[Releases](https://github.com/myguard-labs/gozer/releases) have binaries for Linux,
FreeBSD and OpenBSD, on amd64 and arm64. [`download.sh`](download.sh) fetches the
latest one and installs it only if it matches the release's `checksums.txt`. Tell it
the OS, the architecture and where to put the binary:

```sh
curl -fsSLO https://raw.githubusercontent.com/myguard-labs/gozer/main/download.sh
sh download.sh linux amd64 /usr/local/bin
```

A fourth argument, `gazor`, `gyzor` or `gdcc`, gets you that program instead. No curl?
Download the script with `fetch` on FreeBSD or `ftp` on OpenBSD. The script itself
uses whichever it finds.

The Linux and FreeBSD binaries are static. OpenBSD wants system calls to go through
its libc, so those link to libc and libpthread from the base system.

To build it yourself, with the dependencies already in `vendor/`:

```sh
go build -mod=vendor -trimpath -ldflags="-s -w" -o gozer ./cmd/gozer
```

## Commands

```text
gozer [serve]           run the HTTP server (default 0.0.0.0:8077)
gozer stats             print the metrics of the local server
gozer health            check the local server, for a container HEALTHCHECK
gozer razor-register    get a Razor identity and save it (--user/--pass/--out)
gozer pyzor-register    make a Pyzor key and save it (--user/--key/--home/--servers)
gozer dcc-register      save a DCC client-id and password (--client-id/--passwd/--out)
gozer version           print the version
```

`stats` and `health` take the same `--host` and `--port` as `serve`.

## HTTP API

The body is the raw message, at most 8 MiB. Every `POST` needs the token, as
`Authorization: Bearer <token>` or `X-DRP-Token: <token>`.

| Request | What it does | Answer |
| --- | --- | --- |
| `POST /check` | Looks the message up. Reports nothing. | see below |
| `POST /report` | Reports it as spam. | `{"dcc":true,"razor":true,"pyzor":true}` |
| `POST /revoke` | Reports it as ham. DCC cannot take a report back, so its value is `null`. | `{"dcc":null,"razor":true,"pyzor":true}` |
| `GET /health` | Health check, no token. | `ok` |
| `GET /metrics` | Prometheus metrics, no token. | text |

```json
{ "dcc":   { "action": "reject", "bulk": 16777200 },
  "razor": { "hit": true },
  "pyzor": { "count": 42, "wl": 0 } }
```

- `dcc.bulk` is how often DCC has seen the message body. At 16777200 DCC stops
  counting and calls it "many"; only then is the action `reject`. Below that it is
  `unknown`, and your filter can set its own threshold. `bulk` is `null` if DCC
  whitelists the message, has no count for the body or did not answer.
- `pyzor.count` is the number of reports and `pyzor.wl` the number of whitelistings. A
  message without usable text has no Pyzor digest and gets 0.
- An answer from the cache has the header `X-DRP-Cache: hit`.

| Status | Meaning |
| --- | --- |
| `400` | empty body |
| `401` | wrong or missing token |
| `413` | body over 8 MiB |
| `503` | no token configured, no free slot within the backend timeout, or more than 1,024 requests already waiting |

If a network fails, the answer looks the same as "not found" for Razor and Pyzor. The
log and `gozer_backend_error_total{backend="dcc|razor|pyzor"}` tell you which one it
was. The metrics also count requests, wrong tokens, cache hits and misses and Redis
errors, and have a latency histogram.

## Configuration

Set an environment variable, or the flag if there is one. The flag wins.

| Variable | Flag | Default | Purpose |
| --- | --- | --- | --- |
| `GOZER_TOKEN`, `GOZER_TOKEN_FILE` | `--token` | none | Shared secret. Without it every `POST` gets a `503`. |
| `GOZER_HOST`, `GOZER_PORT` | `--host`, `--port` | `0.0.0.0`, `8077` | Listen address. |
| `GOZER_MAX_CONCURRENT` | `--max-concurrent` | number of CPUs | Requests handled at once, each with up to 8 MiB of mail. |
| `GOZER_BACKEND_TIMEOUT` | `--backend-timeout` | `6` | Time for all three lookups of one request, DNS included. Seconds, or a value like `1m30s`; at most 10 minutes. |
| `GOZER_CACHE_TTL` | `--cache-ttl` | `300` | Seconds to keep a verdict. `0` turns the cache off. |
| `GOZER_CACHE_SIZE` | `--cache-size` | `4096` | Verdicts kept in memory. |
| `GOZER_REDIS_URL` | | none | Shared cache, e.g. `redis://valkey:6379/5`. |
| `GOZER_REDIS_PREFIX` | | `drp:check:` | Prefix for the Redis keys. |
| `GOZER_VERBOSE` | `--verbose` | `0` | Log every request, and the configuration at startup. |
| `GOZER_LOG_STDOUT` | `--log-stdout` | `0` | Send informational lines to stdout. Errors and warnings stay on stderr. |
| `RAZOR_MIN_CF` | `--min-cf` | `ac` | Lowest Razor confidence that counts: `ac` (the server's average), `ac+N`, `ac-N` or a number. |

### The cache

The key is the SHA-256 of the whole message, headers included. The same spam sent to
someone else has another `To` and is looked up again. A verdict with a failed lookup
is not cached.

With `GOZER_REDIS_URL` several servers share one cache, and a report on one of them
clears the verdict for all. There are two exceptions: while Redis is down, and while
old and new versions run side by side. The others can then keep the old verdict for up
to `GOZER_CACHE_TTL`. Give servers that ask other networks, or use another
`RAZOR_MIN_CF`, a prefix of their own.

### Identities

Checking works anonymously on all three networks. Reporting to Razor needs an
identity; without one, `/report` skips Razor.

| Network | From the environment | From a file |
| --- | --- | --- |
| Razor | `RAZOR_USER` and `RAZOR_PASS` | `gazor-identity` in `RAZORHOME` or `--razor-home` (`/var/lib/razor`) |
| DCC | `DCC_CLIENT_ID` and `DCC_CLIENT_PASSWD` | `DCC_IDS`, or `/var/dcc/ids` |
| Pyzor | `GYZOR_USER` and `GYZOR_KEY`, for every server | `accounts` in `PYZOR_HOME` or `--pyzor-home` (`/var/lib/pyzor`) |

The environment wins. `RAZOR_USER`, `RAZOR_PASS`, `DCC_CLIENT_PASSWD` and `GYZOR_KEY`
also have a `_FILE` form that reads the value from a file, such as a Docker secret.

The `*-register` commands save an identity where gozer looks for it. They also print
it as `KEY=value` lines, in case you would rather use the environment:

```sh
gozer pyzor-register --user alice | grep '^GYZOR_' > pyzor.env
```

DCC has no registration: a server operator gives you the id and password.
`dcc-register` saves those, and does not print the password.

**Pyzor accounts file.** This is the same file `pyzor` itself writes, one line per
server:

```text
# host : port : username : salt,key
public.pyzor.org : 24441 : you@example.com : 0123abcd,4567ef89...
```

In a read-only container, mount it:

```yaml
volumes:
  - ./pyzor-accounts:/var/lib/pyzor/accounts:ro
```

If a `servers` or `accounts` file is there but cannot be read, gozer switches Pyzor
off and says so in the log. The alternative is sending your digests to another server
or under another name. DCC and Razor keep working.

### Choosing the servers yourself

It is always DNS. If yours is unreliable, name the servers. Each variable takes a
comma-separated list of `host[:port]`, where the host is a name or an IP address. Put an
IPv6 address with a port in brackets: `[2001:db8::1]:6277`.

gozer refuses to start if it cannot read a DCC or Pyzor server. It does not check
`GAZOR_DISCOVERY`: Razor tries those servers in order, and lookups fail only if none of
them works.

| Variable | Flag | Servers |
| --- | --- | --- |
| `DCC_SERVERS` | `--dcc-servers` | DCC |
| `GYZOR_SERVERS` | `--pyzor-servers` | Pyzor |
| `GAZOR_DISCOVERY` | `--razor-discovery` | Razor's discovery servers |

## What leaves your server

gozer never writes a message to disk. The cache, in memory or in Redis, holds a hash
and a verdict.

A **check** sends fingerprints: DCC checksums, Razor signatures and a Pyzor digest.

A **report can send the mail itself**, to Razor. If the Razor server does not know a
reported part yet, it asks for the text, and gozer uploads that part with the message
headers. Every Razor client does this. It only happens if you gave gozer a Razor
identity.

The connection between your mail filter and gozer is plain HTTP and does carry the
message. Keep it on a private network.

## The family

| Repository | What it is |
| --- | --- |
| [gdcc](https://github.com/myguard-labs/gdcc) | DCC client, library and command |
| [gazor](https://github.com/myguard-labs/gazor) | Razor client, library and command |
| [gyzor](https://github.com/myguard-labs/gyzor) | Pyzor client, library and command |
| [gozer](https://github.com/myguard-labs/gozer) | HTTP server with all three built in |
| [rspamd-dcc-razor-pyzor](https://github.com/myguard-labs/rspamd-dcc-razor-pyzor) | Docker image, and plugins for rspamd, SpamAssassin and Dovecot |

The article [Rspamd DCC, Razor and Pyzor in one Go backend](https://deb.myguard.nl/articles/rspamd-dcc-razor-pyzor/)
covers the whole setup. The image is on
[Docker Hub](https://hub.docker.com/r/eilandert/rspamd-dcc-razor-pyzor).

### The name

Gozer is the god in *Ghostbusters* who turns up at the end and has minions do the
work. This one has three: **g**dcc, **g**azor and **g**yzor. Yes, `DRP` is just
**D**CC, **R**azor and **P**yzor.

## Tests

```sh
go test -mod=vendor ./...    # includes a run from HTTP to three fake networks
./fuzz.sh                    # fuzzing, 10 minutes per target; ./fuzz.sh 1h for longer
```

CI also runs the race detector, a short fuzz run, staticcheck, gosec, govulncheck and
CodeQL, tests `download.sh` and builds every release target.

## License

GPLv3, see [LICENSE](LICENSE). Copyright (C) 2026 Thijs Eilander. The three clients in
`vendor/` keep their own licence files. gdcc contains code ported from DCC; its notice
is in [LICENSE.DCC](LICENSE.DCC).

Releases up to v1.0.0 were published under the MIT licence.
