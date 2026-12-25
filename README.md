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

Clot, nginx 1.31.11 with `proxy_cache`, Varnish 9.1.1 and [Vinyl Cache](https://vinyl-cache.org) 9.1.1 on a Ryzen 7 9800X3D under WSL2: four CPUs for the server, two for HTTP/2, twelve for the clients ([`wrk`](https://github.com/wg/wrk) and `h2load`), every page already in the cache. Medians of four rounds; Vinyl Cache has no TLS of its own.

Requests per second, more is better:

| | Clot | nginx | Varnish | Vinyl Cache |
|---|---:|---:|---:|---:|
| 200 bytes | **237,494** | 56,053 | 81,994 | 83,358 |
| 20 KB | **223,065** | 55,222 | 82,147 | 80,921 |
| 200 KB | **91,721** | 39,906 | 53,081 | 52,767 |
| 20 KB, 10,000 different pages | **201,854** | 53,683 | 79,893 | 79,931 |
| 20 KB, a new connection each time | **115,883** | 41,522 | 50,952 | 51,965 |
| 20 KB, only 16 connections | 96,407 | **99,805** | 60,869 | 61,794 |
| 20 KB, HTTPS | **175,953** | 58,374 | 52,051 | – |
| 20 KB, HTTP/2 over HTTPS | **153,867** | 73,057 | 14,529 | – |

The slowest 1% of the answers take at least this many milliseconds, less is better:

| | Clot | nginx | Varnish | Vinyl Cache |
|---|---:|---:|---:|---:|
| 200 bytes | **2.4** | 8.5 | 11.9 | 12.1 |
| 20 KB | **2.7** | 7.6 | 12.2 | 12.3 |
| 200 KB | **5.7** | 13.9 | 16.5 | 18.9 |
| 20 KB, 10,000 different pages | **2.8** | 7.8 | 12.4 | 13.1 |
| 20 KB, a new connection each time | **6.3** | 19.7 | 11.1 | 10.3 |
| 20 KB, only 16 connections | **0.3** | 0.4 | 0.4 | 0.4 |
| 20 KB, HTTPS | **4.4** | 8.0 | 19.1 | – |
| 20 KB, HTTP/2 over HTTPS | **11.4** | 18.6 | 178.1 | – |

With only 16 connections nginx answers a few more requests, with 3.9 cores against 2.2. For the 10,000 pages (200 MB) Clot takes 211 MB of memory, nginx 277, Varnish 405 and Vinyl Cache 398. Each of them runs in a container, all on one private loopback; `bench/run.py` lists everything that favours or hurts each of them.

Clot can also be built for how it runs, which gave 3% to 8% more requests here in all but the 16-connection test:

```sh
python3 bench/pgo.py    # builds ./clot, in a minute or two
```

The other three do far more than Clot, and a loopback benchmark is not your site. Measure your own:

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
