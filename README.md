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

Clot, nginx 1.31.11 with `proxy_cache`, Varnish 9.1.1 and [Vinyl Cache](https://vinyl-cache.org) 9.1.1 on a Ryzen 7 9800X3D under WSL2: four CPUs for the server, twelve for the clients ([`wrk`](https://github.com/wg/wrk) and `h2load`), every page already in the cache. Medians of four rounds; Vinyl Cache has no TLS of its own.

Requests per second, more is better:

| | Clot | nginx | Varnish | Vinyl Cache |
|---|---:|---:|---:|---:|
| 200 bytes | **158,464** | 54,225 | 88,073 | 89,102 |
| 20 KB | **88,518** | 43,271 | 63,899 | 64,735 |
| 200 KB | **25,959** | 23,101 | 23,141 | 23,408 |
| 20 KB, 10,000 different pages | **87,759** | 41,884 | 63,675 | 64,288 |
| 20 KB, a new connection each time | **20,311** | 17,684 | 18,324 | 18,367 |
| 20 KB, only 16 connections | 15,665 | **17,941** | 16,493 | 16,402 |
| 20 KB, HTTPS | **64,934** | 41,827 | 33,096 | – |
| 20 KB, HTTP/2 over HTTPS | **112,039** | 75,215 | 26,208 | – |

The slowest 1% of the answers take at least this many milliseconds, less is better:

| | Clot | nginx | Varnish | Vinyl Cache |
|---|---:|---:|---:|---:|
| 200 bytes | **4.3** | 7.9 | 16.4 | 16.4 |
| 20 KB | **8.7** | 9.0 | 26.3 | 26.6 |
| 200 KB | **34.0** | 79.4 | 73.8 | 72.0 |
| 20 KB, 10,000 different pages | **8.8** | 9.5 | 28.0 | 27.9 |
| 20 KB, a new connection each time | 27.0 | 33.2 | 28.8 | **26.4** |
| 20 KB, only 16 connections | 1.5 | **1.0** | 1.4 | 1.4 |
| 20 KB, HTTPS | **11.8** | 13.4 | 49.4 | – |
| 20 KB, HTTP/2 over HTTPS | **11.0** | 15.1 | 100.9 | – |

Clot is last with only 16 connections, though it uses the least CPU there: half a core, against 0.8 to 1.5. For the 10,000 pages (200 MB) it takes 212 MB of memory, nginx 276, Varnish 409 and Vinyl Cache 402. The three rivals run in containers and Clot does not; `bench/run.py` lists everything that favours or hurts each of them.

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
