# Clot

**A caching HTTP reverse proxy, written in [Blood](https://github.com/anomalyco/blood).** It sits in front of your site, keeps pages in memory and *clots* identical requests: when a thousand visitors ask for the same page at once, your site is asked once.

> **Experimental.** Clot is a prototype and Blood is pre-alpha. A runtime trap stops the whole server and empties the cache, and nobody has audited Blood's TLS. Don't put it in front of a site you care about.

## What it does

- **One fetch per page.** Requests for a page that is already being fetched wait for that answer.
- **Stale while it refreshes.** An expired page is still served at once while one request renews it, and it stays if the origin fails.
- **Careful with private pages.** A request with `Authorization` or a cookie you didn't list goes to the origin, and a response with `Set-Cookie`, `private`, `no-store` or `no-cache` is never stored.
- **Standard rules.** `Cache-Control`, `Expires`, `Age`, `Vary`, `ETag`, `Last-Modified`, `stale-while-revalidate`, and byte ranges, so videos can seek.
- **Streaming.** A response reaches the visitor while it still arrives from your site, whatever its size. Those up to 8 MB can be cached.
- **HTTPS.** TLS 1.3 with HTTP/2 and HTTP/1.1. Clot talks plain HTTP/1.1 to your site.
- **Bounded.** Memory, descriptors, slow clients and slow origins all have a limit.

It does not do WebSockets (they get a `501`), TLS 1.2, HTTPS to your site, or a different certificate for each site.

## Run it

You need [Blood](https://github.com/anomalyco/blood) and Clang 16 or later, on Linux.

```sh
blood build clot.main -o clot
./clot --origin 127.0.0.1:8000
```

Then open <http://localhost:8080>. The `X-Cache` header says what happened: `HIT`, `STALE`, `MISS` or `PASS`.

| Flag | Default | |
|---|---|---|
| `--origin ADDR` | required | Your site, as `ip:port` |
| `--listen ADDR` | `0.0.0.0:8080` | Where visitors connect |
| `--tls-listen ADDR` | | Where visitors connect with HTTPS. Needs `--cert` and `--key` |
| `--cert FILE` | | Certificate in PEM: your site's first, then the intermediate ones |
| `--key FILE` | | Its private key in PEM, without a password |
| `--admin ADDR` | `127.0.0.1:6082` | Statistics and purges. It has no password: keep it private |
| `--workers N` | one per CPU | Threads |
| `--memory-mb N` | `1024` | Size of the cache |
| `--ttl SECONDS` | `120` | For pages that don't say how long they last |
| `--grace SECONDS` | `10` | How long an expired page may still be served |
| `--origin-timeout SECONDS` | `60` | How long your site may stay silent. A page that takes longer than this to arrive is not cached |
| `--ignore-cookie PREFIX` | | Cookies that don't make a page private, such as `_ga`. Repeat it for more |

Addresses are always `ip:port`: write `127.0.0.1:8000`, not `localhost:8000`.

```sh
curl localhost:6082/stats
curl -X POST -H 'X-Host: example.com' -H 'X-Target: /news' localhost:6082/purge
curl -X POST localhost:6082/purge-all
```

`X-Host` is exactly what the browser sends, port included. `{"purged":false}` means that no such page was in the cache.

### HTTPS

To try it on your computer, make a certificate:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -keyout key.pem -out cert.pem -subj /CN=localhost \
  -addext basicConstraints=CA:FALSE -addext subjectAltName=DNS:localhost
./clot --origin 127.0.0.1:8000 --tls-listen 0.0.0.0:8443 --cert cert.pem --key key.pem
```

Open <https://localhost:8443>. The browser warns you, because nobody signed this certificate. Without `CA:FALSE` Clot refuses it.

- Clot reads the files only when it starts, and doesn't check their dates. Restart it after you renew the certificate; this empties the cache.
- A client that sends an IP address as the TLS server name is refused, as the standard asks. Browsers and curl don't; `wrk` does, so give it a host name.
- The plain HTTP port stays open. To hide it, use `--listen 127.0.0.1:8080`.
- Your site gets `X-Forwarded-Proto: https` with every HTTPS request, and can redirect the others.

### Before you put it in front of people

- **A page that says nothing about caching is kept for 120 seconds and shown to everybody.** Clot knows that a page is personal from a cookie or `Authorization` in the request, or from `Set-Cookie` in the response. If your site knows its users in another way, such as their IP address, send `Cache-Control: private` or start Clot with `--ttl 0`.
- **Any cookie you didn't list turns the cache off for that visitor.** If you use analytics, add its cookies, for example `--ignore-cookie _ga`. Never list a session cookie.
- **Your site sees Clot's IP address, not the visitor's.**

### When something goes wrong

| You see | It means |
|---|---|
| `502` | Your site refused the connection, or closed it before answering |
| `504` | Your site didn't accept the connection in 3.5 seconds, or stayed silent for `--origin-timeout` |
| `503` | Too many requests to your site at once, or no memory left for them |
| A page that stops with a network error | Your site stopped in the middle of an answer. Clot cuts the connection so that nobody takes a part for the whole |
| `X-Cache: STALE` | The page has expired. Clot is renewing it, or your site is not answering |

Clot writes no log: `errors` in `/stats` counts failed requests. Don't start two Clots on the same port: visitors would reach one or the other at random.

## Speed

The first version of Clot, with plain HTTP only, against Varnish 9.1.1 on a Ryzen 7 9800X3D under WSL2: four CPUs for the server, twelve for [`wrk`](https://github.com/wg/wrk), everything already in the cache. Medians of five rounds.

| | Clot, req/s | Varnish, req/s | Clot, p99 | Varnish, p99 |
|---|---:|---:|---:|---:|
| 200 bytes | 162,997 | 89,419 | 4.4 ms | 15.9 ms |
| 20 KB | 90,072 | 62,527 | 8.6 ms | 27.8 ms |
| 200 KB | 26,166 | 23,905 | 30.8 ms | 68.3 ms |
| 20 KB, 10,000 different pages | 87,401 | 64,060 | 8.9 ms | 28.5 ms |
| 20 KB, a new connection each time | 20,517 | 18,231 | 24.2 ms | 28.6 ms |
| 20 KB, 16 connections | 15,620 | 16,613 | 1.5 ms | 1.3 ms |

Varnish does far more than Clot, and a loopback benchmark is not your site. Measure your own:

```sh
python3 bench/run.py --help    # the images it needs, and how to build them
python3 bench/run.py
```

## Work on it

```sh
blood check && blood test
blood build clot.main -o clot && python3 tests/e2e.py
python3 tests/soak.py    # impolite clients of every kind, for 30 seconds
```

| File | |
|---|---|
| `src/policy.blood` | What may be cached, for how long and for whom |
| `src/store.blood` | The cache: 64 shards, SIEVE eviction, who waits for which fetch |
| `src/origin.blood` | Requests to the origin and its responses |
| `src/range.blood` | Byte ranges and "not modified" answers |
| `src/front.blood` | TLS and HTTP/2, without a socket |
| `src/worker.blood` | One event loop per thread |

## License

[MIT](LICENSE)
