# Security

Clot is experimental and nobody has audited it, nor the TLS of [Blood](https://github.com/anomalyco/blood) that it uses. Fixes go into the latest release only.

## Report a vulnerability

Open an [issue](https://github.com/B0redDev/clot/issues) that says only that you found one and how to reach you, without any detail of it. You get an answer there, and a private place for the rest.

What counts most here: one visitor getting a page made for another, a page put into the cache by somebody who should not be able to, requests that Clot and the site behind it read differently, memory errors, and anything a client can send that stops Clot.

## What to know before you use it

- **The `--admin` port can empty the cache and shows statistics.** Without `--admin-token-file` anyone who reaches it can. The token travels as plain text: keep the port on a private network.
- **Clot talks plain HTTP to your site.** Between two machines, use a network you trust.
- **Rules decide who sees what.** `unset Cookie` makes all visitors see the same page: put a `pass` before it for the pages that know their visitor.
- **The access log holds no address, query or cookie.** Errors on stderr name the host and the path.
