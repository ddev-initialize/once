# once

One-time secret sharing. HTML + CSS, a little JS (fragment key, copy, download), a small Go server, no dependencies.

```sh
go run .            # http://localhost:8080
go test ./...
```

Env: `PORT` (8080), `DATA_DIR` (`data`).

## How it works

Encryption happens in the browser (`templates/once.js`, Web Crypto). The server
never sees plaintext or the key.

1. The browser makes a random 256-bit key, encrypts the pairs with AES-256-GCM,
   and posts only the ciphertext plus `sha256(key)`.
2. The server writes one file per secret: expiry, `sha256(sha256(key))`,
   ciphertext. The link is `/s/{id}#{key}`; browsers never send the `#fragment`.
3. "reveal" posts `sha256(key)`. If it matches, the server deletes the file and
   returns the ciphertext; the browser decrypts it. A wrong key leaves the secret
   intact. `os.Remove` succeeds once, so only one reader ever gets it.
4. GET only shows the reveal button, so link previews can't burn secrets.
   Expired files are swept every five minutes.

`POST /` is globally limited to a burst of 10 requests, refilling one slot
every 6 seconds. Excess requests return 429 with `Retry-After: 6`, before the
body is parsed. The limit is in memory and resets on restart. It slows abuse;
sustained traffic can still fill the volume. Reveals and page views are unaffected.

JSON downloads contain an ordered array of `[key, value]` pairs, preserving
duplicate and blank keys.

Strict CSP (same-origin script and CSS only), `no-referrer`, `no-store`,
cross-origin POSTs blocked.

## Deploy (Railway)

`.railway/railway.go` defines the service and a volume at `/data`.

```sh
go -C .railway mod download
railway config plan
```
