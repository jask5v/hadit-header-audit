# hadit-header-audit

Go CLI that reads a list of URLs, requests each one, and scores the security
headers it sees. It is aimed at quick checks of nginx-fronted services where
the same header policy should hold across many hostnames.

## Checks

- `Strict-Transport-Security` with a positive `max-age`
- `Content-Security-Policy` present
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options` set to `DENY` or `SAMEORIGIN`, or a CSP `frame-ancestors` directive
- `Referrer-Policy` present
- `Permissions-Policy` present

Each matched check adds one point. The maximum score is 6. When any URL
scores below `--min-score`, the command exits 1 after printing the full
report. Request errors also count as failures.

## Usage

```sh
go install github.com/jask5v/hadit-header-audit@latest
hadit urls.txt --min-score 3
```

Input is one URL per line. Blank lines and lines starting with `#` are
ignored. Relative paths are accepted. Use `--json` for a machine-readable
report and `--timeout` to cap each request.

```text
$ hadit urls.txt --min-score 3
https://service-a.test  score=5/6  missing=x-frame-options
https://service-b.test  score=2/6  missing=content-security-policy,referrer-policy
checked=2 below_min=1 min_score=3
```

Redirects are not followed, so the audited response is the first one the
server sends. A 4xx or 5xx response still gets scored; the status code is
included in JSON output.

## Tests

```sh
go test ./...
```

The tests use `httptest` and do not touch the network.

Headers can vary by route and upstream, so treat the score as a quick
inventory signal rather than a compliance result.
