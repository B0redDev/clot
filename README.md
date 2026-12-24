# Clot

**A caching HTTP reverse proxy, written in [Blood](https://github.com/anomalyco/blood).** It sits in front of your site, keeps pages in memory and *clots* identical requests: when a thousand visitors ask for the same page at once, your site is asked once.

> **Experimental.** Clot is a prototype and Blood is pre-alpha. A runtime trap stops the whole server and empties the cache. Don't put it in front of a site you care about.

## What it does

- **One fetch per page.** Requests for a page that is already being fetched wait for that answer.
- **Stale while it refreshes.** An expired page is still served at once while one request renews it, and it stays if the origin fails.
- **Careful with private pages.** A request with `Authorization` or a cookie you didn't list goes to the origin, and a response with `Set-Cookie`, `private`, `no-store` or `no-cache` is never stored.
- **Standard rules.** `Cache-Control`, `Expires`, `Age`, `Vary`, `ETag`, `Last-Modified`, `stale-while-revalidate`.
- **Bounded.** Memory, descriptors, slow clients and slow origins all have a limit.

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
| `--admin ADDR` | `127.0.0.1:6082` | Statistics and purges. It has no password: keep it private |
| `--workers N` | one per CPU | Threads |
| `--memory-mb N` | `1024` | Size of the cache |
| `--ttl SECONDS` | `120` | For pages that don't say how long they last |
| `--grace SECONDS` | `10` | How long an expired page may still be served |
| `--origin-timeout SECONDS` | `60` | |
| `--ignore-cookie PREFIX` | | Cookies that don't make a page private, such as `_ga`. Repeat it for more |

```sh
curl localhost:6082/stats
curl -X POST -H 'X-Host: example.com' -H 'X-Target: /news' localhost:6082/purge
curl -X POST localhost:6082/purge-all
```

## Speed

Clot against Varnish 9.1.1 on a Ryzen 7 9800X3D under WSL2: four CPUs for the server, twelve for [`wrk`](https://github.com/wg/wrk), everything already in the cache. Medians of five rounds.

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
docker pull varnish:latest && docker pull nginx:alpine
printf 'FROM alpine\nRUN apk add --no-cache wrk\nENTRYPOINT ["wrk"]\n' | docker build -t clot-wrk -
python3 bench/run.py
```

## Work on it

```sh
blood check && blood test
blood build clot.main -o clot && python3 tests/e2e.py
```

| File | |
|---|---|
| `src/policy.blood` | What may be cached, for how long and for whom |
| `src/store.blood` | The cache: 64 shards, SIEVE eviction, who waits for which fetch |
| `src/origin.blood` | Requests to the origin and its responses |
| `src/worker.blood` | One event loop per thread |

## License

[MIT](LICENSE)
