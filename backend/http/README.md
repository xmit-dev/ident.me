# identhttp

Build with `make` and run the unit tests with `make test`. For an end-to-end
check, run `bash smoke.sh /path/to/test.mmdb` with a MaxMind test database,
Redis, OpenSSL, jq and an HTTP/3-capable curl. It uses loopback, disposable
certificates and a private Redis process. It never requests an ACME certificate.

The xmit-dev/sys NixOS configuration builds and deploys this service on
the service IPv4 and IPv6 addresses. Set one `-listen-address=IP` per
address, `-domain=ident.me` or `-domain=tnedi.me`, `-geoip-path=FILE` and
`-cert-directory=DIR`. The latter contains private keys and must be private
to the service. Provision DB-IP updates by atomic rename and restart the
service. The running process memory-maps the old file until restart.

HTTP, HTTPS and HTTP/3 use ports 80, 443 and 443/UDP. For isolated tests,
pass `-no-acme`, `-http-port=PORT` and `-https-port=PORT`. The server reads
autocert PEM bundles named after each hostname, with a `+rsa` suffix for
RSA. It renews them via Let's Encrypt HTTP-01 and saves its own account in
`acme-account.json`. Optional `IDENTHTTP_PROXY=host=address:port,...` entries
forward requests over HTTP and export a certificate and private key on renewal.

Set `IDENT_REDIS_ADDR=host:port` to share statistics and the identifier
counter with the other ident daemons. Address lookups batch best-effort
statistics for up to 25 ms or 1,024 requests. A bounded queue protects
lookups during Redis outages. The `/n` endpoint always waits for Redis
and fails if the counter is unavailable.
