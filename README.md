# Clot

**A caching HTTP reverse proxy, written in [Blood](https://github.com/anomalyco/blood).** It sits in front of your site, keeps pages in memory and *clots* identical requests: when a thousand visitors ask for the same page at once, your site is asked once.

> **Experimental.** Clot is young and Blood is pre-alpha. A runtime trap stops the whole server and empties the cache, and nobody has audited Blood's TLS. Don't put it alone in front of a site you care about.

## What it does

- **One fetch per page.** Requests for a page that is already being fetched wait for that answer.
- **Stale while it refreshes.** An expired page is still served at once while one request renews it. When your site fails, visitors get the last good page. With `--refresh-ahead`, a popular page can be renewed before it expires.
- **Each body once.** When `Vary` makes several copies of a page and their bodies are identical, memory holds the body once. Each copy keeps its own headers and lifetime.
- **Pages that survive a crash.** With a directory for them, Clot starts with the pages it had. 40,000 of them, 1.6 GB, are back in two seconds.
- **Only what is new in a page.** To a browser that already has a page of your site, Clot can send the next one as the difference: 5 KB instead of 50.
- **Several origins.** Requests are shared out among those that answer their checks.
- **It checks itself.** Clot can compare the pages it serves with your site's, and tells you when visitors share one that they should not.
- **Metrics and an access log.** For Prometheus and as JSON, without addresses, queries or cookies.
- **A live panel.** `clot panel` shows in the terminal what your visitors get and what reaches your site.
- **Careful with private pages.** A request with `Authorization` or a cookie you didn't list goes to the origin, and a response with `Set-Cookie`, `private`, `no-store` or `no-cache` is never stored.
- **One file for everything, changed while it runs.** Where your site is, how much memory to use, which pages skip the cache, which cookies don't matter, how long pages last. The cache stays.
- **Standard rules.** `Cache-Control`, `Expires`, `Age`, `Vary`, `ETag`, `Last-Modified`, `stale-while-revalidate`, and byte ranges, so videos can seek.
- **Streaming.** A response reaches the visitor while it still arrives from your site, whatever its size. Those up to 8 MB can be cached.
- **HTTPS.** TLS 1.3 with HTTP/2 and HTTP/1.1. Clot talks plain HTTP/1.1 to your site.
- **Bounded.** Memory, descriptors, slow clients and slow origins all have a limit.

It does not do WebSockets (they get a `501`), TLS 1.2, HTTPS to your site, or a different certificate for each site.

## Run it

With Docker, for a site on port 8000 of the same machine:

```sh
docker run --network host ghcr.io/b0reddev/clot --origin 127.0.0.1:8000
```

For a site in another container, put both on one Docker network and give its name:

```sh
docker run --network my-network -p 8080:8080 ghcr.io/b0reddev/clot --origin my-site:80
```

Without Docker, take the program from the [releases](https://github.com/B0redDev/clot/releases). From 0.2.0 on, `gh attestation verify clot-*.tar.gz --repo B0redDev/clot` proves that GitHub built it from this code. It runs on Linux with glibc 2.34 or later, such as Debian 12 and Ubuntu 22.04, on x86-64 processors with AVX2 and on 64-bit Arm ones from Armv8.2 on. `clot.service`, next to it, runs it under systemd.

```sh
./clot --origin 127.0.0.1:8000
```

To build it you need [Blood](https://github.com/anomalyco/blood), Clang 16 or later (18 on Arm), and Git:

```sh
blood pkg fetch
blood build clot.main -o clot
```

Then open <http://localhost:8080>. The `X-Cache` header says what happened: `HIT`, `STALE`, `MISS` or `PASS`.

| Flag | Default | |
|---|---|---|
| `--origin HOST:PORT` | required | Your site. A name is looked up again every 10 seconds. Repeat it for more |
| `--health PATH` | | A page to check the origins with every 5 seconds, `/health` or `example.com/health` |
| `--listen ADDR` | `0.0.0.0:8080` | Where visitors connect |
| `--tls-listen ADDR` | | Where visitors connect with HTTPS. Needs `--cert` and `--key` |
| `--cert FILE` | | Certificate in PEM: your site's first, then the intermediate ones |
| `--key FILE` | | Its private key in PEM, without a password |
| `--admin ADDR` | `127.0.0.1:6082` | Statistics and purges. Without a token keep it private |
| `--admin-token-file FILE` | | What requests to `--admin` must show: `Authorization: Bearer TOKEN`, 16 characters or more |
| `--workers N` | one per CPU | Threads |
| `--memory-mb N` | `1024` | Size of the cache |
| `--ttl TIME` | `120` | For pages that don't say how long they last: seconds, or `15m`, `2h`, `7d` |
| `--grace TIME` | `10` | How long an expired page may still be served while it is renewed |
| `--keep TIME` | `1h` | How long an expired page may be served when your site fails |
| `--refresh-ahead TIME` | `0` (off) | Renew a popular page shortly before it expires. A copy with 3 or more hits since it was stored is renewed when it is hit in its last `TIME`, or in the last half of the time it had left on arrival if that is shorter. That visitor still gets a `HIT` at once. Nothing is renewed on a timer |
| `--early-hints on\|off` | `off` | Pass the `Link` lines of your site's `103 Early Hints` on, over HTTP/1.1 and HTTP/2, up to 8 KiB for a response. Only the visitor whose request reaches your site (`MISS` or `PASS`) gets them, never one who waits for another's fetch. Nothing of them is stored |
| `--advisor on\|off` | `off` | [Suggest parameters to drop](#see-what-it-does) |
| `--origin-timeout TIME` | `60` | How long your site may stay silent. A page that takes longer than this to arrive is not cached |
| `--ignore-cookie PREFIX` | | Cookies that don't make a page private, such as `_ga`. Repeat it for more |
| `--access-log FILE` | | A line for each answer; `-` is the standard output |
| `--cache-dir DIR` | | [Keep the pages over a restart](#keep-the-pages-over-a-restart), in a directory of their own |
| `--self-check TIME` | | [Compare a page with your site](#let-it-check-itself) this often, such as `10s` |
| `--dictionary-mb N` | `0` | [Send only what is new in a page](#send-only-what-is-new-in-a-page), with this much memory for pages that visitors still have |
| `--config FILE` | | All of these in a file, and [rules](#rules). A flag counts more than the file |
| `--check` | | Only says whether there is a mistake in the flags, the file or the certificate |

The other addresses are always `ip:port`: write `127.0.0.1:8080`, not `localhost:8080`.

```sh
curl localhost:6082/stats
curl -X POST -H 'X-Host: example.com' -H 'X-Target: /news' localhost:6082/purge
curl -X POST localhost:6082/purge-all
```

`X-Host` is exactly what the browser sends, port included. `{"purged":false}` means that no such page was in the cache.

A site that already sends `PURGE` requests can send them to `--admin`. These go through the rules as a visitor's request does, so any address of a page removes all its copies:

```sh
curl -X PURGE -H 'Host: example.com' localhost:6082/news
```

To purge pages that belong together, have your site name them in a `Surrogate-Key` header, with spaces between the tags: `Surrogate-Key: article-42 front-page`. Then one request removes all that have a tag:

```sh
curl -X POST -H 'X-Tag: article-42' localhost:6082/purge-tag
```

The answer is `{"purged":N}`, the number of pages removed, with all their `Vary` copies. Tags are case-sensitive, and a request takes exactly one, of visible ASCII; otherwise it gets a `400`. A page with that tag that was already on its way from your site isn't stored. Visitors see the header as your site sent it.

### Keep the pages over a restart

With `--cache-dir` Clot writes each page to disk, too, and reads them back when it starts. It answers from the first moment, while they come in.

- **A page from the disk answers at once, and the first request for it also renews it.** Clot can't know what you purged while it was away.
- The directory takes up to twice `--memory-mb`. Only one Clot can use it, and it must exist. With `clot.service` that is `CacheDirectory=clot` and `cache-dir /var/cache/clot`.
- On disk each `Vary` copy has its whole body, even where memory holds it once, so the directory may not have room for every page that is in memory.
- What changed in the last tenth of a second before a crash may be missing, a purge too. After a power cut, the last half a minute.
- Another version of Clot, or rules that `set` other headers, start with an empty cache. So does Clot after a crash in its first ten seconds, because the pages may be the cause.
- If the disk fails, Clot says so, goes on without it and tries again after a minute.

### See what it does

`clot panel` shows a Clot that is running, second by second:

![Visitors on the left, most of them answered by Clot, a thin stream that goes on to the site. The site is down: its stream is broken, and Clot serves from memory](docs/panel.png)

```sh
clot panel                                                 # the Clot at 127.0.0.1:6082
clot panel 10.0.0.5:6082 --admin-token-file clot-token     # another --admin address, with its token
docker exec -it my-clot clot panel                         # the one in a container
```

`tab` changes to the details: requests, how long visitors and your site waited, failures and memory along one line of time, to see what came first. `q` leaves. The panel only reads `/metrics`, and forgets everything when you close it. The token goes over plain HTTP, as every request to `--admin` does.

`/metrics` on the `--admin` port is for [Prometheus](https://prometheus.io): requests by `hit`, `stale`, `miss` and `pass`, answers by status, how long they and your site took, memory, origins that are down.

```sh
curl localhost:6082/metrics
clot_requests_total{cache="hit"} 48210
clot_origin_seconds_bucket{le="0.25"} 512
...
```

`--access-log` writes a line of JSON for each answer:

```
{"time":"2026-12-26T14:03:11Z","status":200,"cache":"HIT","ms":0,"bytes":29315,"method":"GET","host":"example.com","path":"/news"}
```

- It has no address, query or cookie. A path can still name somebody, such as `/users/mario`. `"cut":true` means that the client left before the end.
- Lines come within a second, and those of two threads can swap places. If the disk can't keep up some are lost and `clot_access_lost_total` counts them: visitors never wait for the log.
- To rotate it, move the file away and send `kill -HUP`.

With `--advisor on` Clot looks for query parameters that make no difference: other values, the same answer. `/advice` on the `--admin` port lists the [rules](#rules) it would suggest:

```sh
curl localhost:6082/advice
{"suggestions":[{"rule":"drop-query utm_source","matches":3}]}
```

- **No rule is applied.** It is evidence from the requests seen, not proof: check a suggestion before you add it, as your site may still need the parameter.
- A suggestion needs at least 3 matches and no answer that speaks against it. An empty list, `{"suggestions":[]}`, means there is none, or the advisor is off.
- It looks only at `GET` answers with status 200 that go into the cache, up to 1 MiB, with at most 16 parameters and an address of at most 2048 bytes. It remembers 1024 recent kinds of address and 64 parameter names.
- It keeps only hashes of values, addresses and pages, in memory. Names that look sensitive, such as `token` or `email`, or are longer than 32 characters are ignored. A reload or a restart starts it over.

### Send only what is new in a page

The pages of a site share most of their HTML. With `--dictionary-mb 64` a browser that has one keeps it as a dictionary ([RFC 9842](https://www.rfc-editor.org/rfc/rfc9842.html)) and gets the next page as the difference from it. Real articles of a news site, compressed:

| From | To an article | Whole | Difference |
|---|---|---|---|
| Another article | 214 KB of HTML | 55 KB | 4 to 6 KB |
| A list of articles | 208 KB of HTML | 55 KB | 29 KB |

- It starts with the second page of a visit. The first one is sent whole, and so is a page that is not in the cache yet.
- **Chrome and Edge** from 130 do it, over HTTPS. **Firefox** from 161 does if your site sends a `max-age`. Safari doesn't, and gets pages as before.
- A page without `Cache-Control` or `Expires` gets `Cache-Control: max-age=0, stale-while-revalidate=...`, because browsers want to know how long they may use it. They still ask for it at each visit, but a script that loads your pages with `fetch` may get one from the browser's cache. Send your own `Cache-Control` if that matters.
- What stands in front of Clot must let `Accept-Encoding`, `Available-Dictionary` and `Use-As-Dictionary` through and leave the pages as they are. On Cloudflare turn on [Shared Dictionaries](https://developers.cloudflare.com/speed/optimization/content/shared-dictionaries/).
- A difference takes about a millisecond to work out. Clot spends at most a third of its time on them: above that, pages are sent whole.
- `clot_dictionary_answers_total` and `clot_dictionary_spared_bytes_total` tell you what you gain.

### Let it check itself

A cache with a wrong rule shows one visitor the page of another, and nothing fails. With `--self-check 10s` Clot takes a page it has just served, at most one every 10 seconds, and asks your site for it again: as that visitor asked, with all the cookies and parameters, and as Clot asks for everybody. That takes three requests, and some more when the answers differ, since a page can change by itself, with a token or one of a few banners. If your site makes a difference that the cache doesn't, you read:

```
clot: self-check: the site has another example.com/news for a visitor with the cookies session than the one everybody gets
```

- Then a rule is missing, such as `if cookie session* then pass`. If the difference is on purpose, there is nothing to do.
- What changes with each answer, such as a token or a banner, doesn't count. To be sure, Clot asks 3 times for a page that is right and up to 15 for one that is not.
- `clot_checks_total` counts how it went: `same`, `personal`, `outdated` for a page that has changed on your site since, and `failed` when your site gave no answer to compare.
- The line has the names of cookies and parameters, never what is in them. There is one for each page, a hundred at most.
- These are real requests: your site gets the visitor's cookies, as it would without a cache, and may count a visit more.

### More than one origin

With several `origin` lines, or a name with several addresses, requests are shared out. Clot checks each address every 5 seconds: with `--health` it asks for that page and wants anything but a 5xx, without it a connection is enough. After two failures in a row the address gets no requests until it answers again. If none answers, all of them are tried.

### The configuration file

Each flag is a line without its dashes, except that `--ttl` is called `default-ttl` there. After them come the [rules](#rules).

```
origin 127.0.0.1:8000
listen 0.0.0.0:80
memory-mb 4096
default-ttl 10m
```

```sh
clot --config clot.conf --check    # is it right?
clot --config clot.conf
kill -HUP $(pidof clot)            # read it again, with the certificate
```

- A reload changes everything but `listen`, `tls-listen`, `admin`, `workers` and `cache-dir`, which need a restart.
- With a mistake in it nothing changes, and Clot says on which line it is. With `clot.service`, `systemctl reload clot` fails and `journalctl -u clot` tells you.
- The cache stays, unless other headers are `set` than before. A smaller `memory-mb` removes what no longer fits.
- After a new `origin` the old site's pages stay until they expire: use `purge-all` if they are wrong.

To replace the program itself without closing the port, run it under `clot-run`. It is in the release archive, not in the Docker image, needs Linux and Python 3, and you don't need it otherwise. Put the new program in place with `mv`, so the file is never half written, and send `clot-run` a `SIGUSR2`:

```sh
./clot-run /usr/local/bin/clot --config clot.conf &
cp /usr/local/bin/clot clot.old    # to go back to
cp clot /usr/local/bin/clot.new && mv /usr/local/bin/clot.new /usr/local/bin/clot
kill -USR2 $!                      # the PID of clot-run
```

- The new one has to read the configuration and the certificate, find the origins and listen before the old one stops. If it can't, `clot-run` says `upgrade failed` and the old one goes on serving. Put the old program back then, or the next restart runs the broken one.
- The old one takes no new connections and finishes the requests it has, however long they take. HTTP/2 clients get a `GOAWAY`, and idle connections are closed after 5 seconds.
- The new one starts with new counters and an empty memory. With [`--cache-dir`](#keep-the-pages-over-a-restart) it takes over the directory and reads the pages back, but another version of Clot starts with an empty cache, as after any restart.
- A new `listen`, `tls-listen`, `admin` or `workers` needs a restart: the upgrade is refused.
- A new `cache-dir` needs no restart, but if another Clot uses it the upgrade fails.
- Send `kill -HUP` to reload the configuration, and `kill` to stop, as before.
- Only a failed start is undone. If the serving Clot dies later, `clot-run` stops too, with the same exit code: starting it again is up to your service manager, as `clot.service` does.

With systemd, copy `clot-run` to `/usr/local/bin`, change `ExecStart` in `clot.service` and restart once:

```
ExecStart=/usr/local/bin/clot-run /usr/local/bin/clot --config /etc/clot.conf
```

Later upgrades are `systemctl kill --kill-who=main -s USR2 clot`, and `journalctl -u clot` says how they went.

### Rules

In the same file you say what is special about your site, one rule a line:

```
# phones get other pages than computers
set X-Device desktop
if header User-Agent *iphone* *android*mobile* then set X-Device phone

# these always come from the site, with their cookies
if path /admin/* /account/* /login then pass
if method POST then pass

# cookies change nothing on all the others
unset Cookie
drop-query utm_* fbclid

# how long pages last, whatever they say themselves
if path /static/* then ttl 52w
if status 404 then ttl 15
```

| Action | |
|---|---|
| `pass` | Asks the site and keeps nothing. The rules after it are not read |
| `set HEADER VALUE` | Tells the site something. Each value has its own copy of a page |
| `unset HEADER` | Takes a header away before the cache and the site see it |
| `drop-query NAME...` | Takes parameters out of the address, for the cache and for the site |
| `ttl TIME` | How long a page lasts: `90`, `15m`, `2h`, `7d`, `52w`. `0` keeps nothing |
| `ttl-from HEADER` | The same, read from a header of the site's answer |

After `if` come conditions joined by `and`, each with `not` before it if you want the opposite: `path`, `host`, `method`, `header NAME`, `cookie` and `query`. `ttl` and `ttl-from` depend only on `path`, `host`, `query` and `status`. A condition takes several values and one is enough. `*` stands for anything. `cookie` and `query` compare the name, or `name=value` if you write an `=`. Upper and lower case differ in paths, cookies and parameters.

- Conditions look at what the visitor sent, not at what earlier rules did. Of several `set` of one header, or of several times, the last one counts.
- **Visitors can't send a header that a rule sets**: Clot takes theirs away, so your site can trust it.
- `ttl` never keeps an answer with `private`, `no-store`, `no-cache` or `Set-Cookie`.
- **`unset Cookie` makes everybody see the same page.** Put a `pass` before it for every page that knows its visitor.

### HTTPS

To try it on your computer, make a certificate:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -keyout key.pem -out cert.pem -subj /CN=localhost \
  -addext basicConstraints=CA:FALSE -addext subjectAltName=DNS:localhost
./clot --origin 127.0.0.1:8000 --tls-listen 0.0.0.0:8443 --cert cert.pem --key key.pem
```

Open <https://localhost:8443>. The browser warns you, because nobody signed this certificate. Without `CA:FALSE` Clot refuses it.

- After you renew the certificate, tell Clot with `kill -HUP`: new connections get the new one, and the cache stays. If the files are wrong it says so and changes nothing. It doesn't check their dates.
- A client that sends an IP address as the TLS server name is refused, as the standard asks. Browsers and curl don't; `wrk` does, so give it a host name.
- The plain HTTP port stays open. To hide it, use `--listen 127.0.0.1:8080`.
- Your site gets `X-Forwarded-Proto: https` with every HTTPS request, and can redirect the others.

### Before you put it in front of people

- **A page that says nothing about caching is kept for 120 seconds and shown to everybody.** Clot knows that a page is personal from a cookie or `Authorization` in the request, or from `Set-Cookie` in the response. If your site knows its users in another way, such as their IP address, send `Cache-Control: private` or start Clot with `--ttl 0`.
- **Any cookie you didn't list turns the cache off for that visitor.** If you use analytics, add its cookies, for example `--ignore-cookie _ga`. Never list a session cookie.
- **Your site sees Clot's IP address.** The visitor's is the last one in `X-Forwarded-For`, or the one before if another proxy stands in front of Clot. Pages for the cache don't carry it: they are for everybody.
- **If Clot stops, so does your site.** `clot.service` starts it again after 0.1 seconds. Without [`--cache-dir`](#keep-the-pages-over-a-restart) its cache is empty then. For a site that must not stop, put a load balancer in front that asks again and falls back to the site itself. For HAProxy:

  ```
  option redispatch
  retries 3
  retry-on conn-failure empty-response
  http-request disable-l7-retry unless { method GET HEAD }
  server clot 127.0.0.1:8080 check inter 1s fastinter 200ms fall 2 observe layer4 error-limit 2 on-error mark-down
  server site 127.0.0.1:8000 check backup
  ```

### When something goes wrong

| You see | It means |
|---|---|
| `502` | Your site refused the connection, or closed it before answering |
| `504` | Your site didn't accept the connection in 3.5 seconds, or stayed silent for `--origin-timeout` |
| `401` on `--admin` | The request doesn't show the token |
| `503` | Too many requests to your site at once, or no memory left for them |
| A page that stops with a network error | Your site stopped in the middle of an answer. Clot cuts the connection so that nobody takes a part for the whole |
| `X-Cache: STALE` | The page has expired. Clot is renewing it, or your site fails |

Each error is a line on stderr, without the query of the page, which could hold a secret:

```
clot: 502 GET example.com/news: cannot connect to the origin
```

After ten in a second each thread only says how many more there were, and if nobody reads them Clot goes on without. `errors` in `/stats` counts them all. Don't start two Clots on the same port: visitors would reach one or the other at random.

## Speed

Clot, nginx 1.31.11 with `proxy_cache`, Varnish 9.1.1 and [Vinyl Cache](https://vinyl-cache.org) 9.1.1 on a Ryzen 7 9800X3D under WSL2: four CPUs for the server, two for HTTP/2, one for new HTTPS connections, twelve for the clients ([`wrk`](https://github.com/wg/wrk) and `h2load`), every page already in the cache. Medians of four rounds of five seconds; Vinyl Cache has no TLS of its own.

Requests per second, more is better:

| | Clot | nginx | Varnish | Vinyl Cache |
|---|---:|---:|---:|---:|
| 200 bytes | **238,894** | 53,952 | 77,778 | 78,576 |
| 20 KB | **200,606** | 52,590 | 76,912 | 77,099 |
| 200 KB | **85,983** | 38,339 | 49,843 | 50,314 |
| 20 KB, 10,000 different pages | **189,419** | 52,492 | 75,993 | 76,878 |
| 20 KB, a new connection each time | **107,028** | 39,134 | 47,462 | 48,113 |
| 20 KB, only 16 connections | **94,376** | 82,268 | 61,087 | 60,849 |
| 20 KB, HTTPS | **172,284** | 55,845 | 48,893 | – |
| 20 KB, a new HTTPS connection each time | **2,880** | 2,037 | 2,006 | – |
| 20 KB, HTTP/2 over HTTPS | **136,467** | 70,031 | 14,465 | – |

The slowest 1% of the answers take at least this many milliseconds, less is better:

| | Clot | nginx | Varnish | Vinyl Cache |
|---|---:|---:|---:|---:|
| 200 bytes | **4.3** | 12.4 | 22.1 | 19.1 |
| 20 KB | **4.6** | 12.4 | 32.3 | 22.3 |
| 200 KB | **7.0** | 16.0 | 27.9 | 28.9 |
| 20 KB, 10,000 different pages | **6.2** | 11.0 | 38.6 | 29.2 |
| 20 KB, a new connection each time | **8.4** | 21.6 | 14.2 | 14.1 |
| 20 KB, only 16 connections | **0.4** | 0.9 | 0.6 | 0.6 |
| 20 KB, HTTPS | **8.3** | 13.4 | 29.8 | – |
| 20 KB, a new HTTPS connection each time | 76.6 | **32.8** | 86.3 | – |
| 20 KB, HTTP/2 over HTTPS | **10.2** | 24.0 | 154.1 | – |

- With only 16 connections Clot and nginx are close, and nginx was ahead in other runs. It used 3.7 cores there, Clot 2.2.
- nginx lets a client that comes back resume its TLS session, which Clot cannot do yet. That saves the clients work: with four CPUs for the server, nginx opened 4,300 HTTPS connections per second and Clot 2,900.
- For the 10,000 pages (200 MB) Clot takes 213 MB of memory, nginx 276, Varnish 407 and Vinyl Cache 399.
- Each of them runs in a container, all on one private loopback; `bench/run.py` lists everything that favours or hurts each of them.

Clot can also be built for how it runs, which gave up to 8% more requests here:

```sh
python3 bench/pgo.py    # builds ./clot, in a minute or two
```

The other three do far more than Clot, and a loopback benchmark is not your site. Measure your own:

```sh
python3 bench/run.py --help    # the images it needs, and how to build them
python3 bench/run.py --seconds 5
```

## Work on it

```sh
blood check && blood test
blood test --tag fuzz --fuzz 60s    # look for inputs that break it
blood build clot.main -o clot && python3 tests/e2e.py
python3 tests/soak.py    # impolite clients of every kind, for 30 seconds
```

| File | |
|---|---|
| `src/policy.blood` | What may be cached, for how long and for whom |
| `src/store.blood` | The cache: 64 shards, SIEVE eviction, who waits for which fetch |
| `src/disk.blood` | The copy of the cache on disk |
| `src/dict.blood` | Pages as the difference from another |
| `src/check.blood` | The self-check |
| `src/advisor.blood` | Which query parameters make no difference |
| `src/rules.blood` | The configuration file, and what its rules do to a request |
| `src/origin.blood` | Requests to the origin and its responses |
| `src/range.blood` | Byte ranges and "not modified" answers |
| `src/front.blood` | TLS and HTTP/2, without a socket |
| `src/site.blood` | Where the site is, and which origins are well |
| `src/chores.blood` | What takes time: names, checks and the access log |
| `src/access.blood` | The lines of the access log |
| `src/stats.blood` | The counters, and `/metrics` |
| `src/panel.blood` | `clot panel`: asks for `/metrics` each second; `panel_data.blood` and `panel_draw.blood` do the rest |
| `src/log.blood` | What went wrong, for stderr |
| `src/worker.blood` | One event loop per thread |
| `clot-run` | Upgrades while it runs |

## License

[MIT](LICENSE)
