# Chapter 11: HTTPS for real

`run.sh` reproduces every run in chapter 11 and saves the output in
`results/raw/ch11-*-mac.txt` (or `-linux.txt`):

- the wall: chapter 10's `veil connect` against example.com, typing a line
  that is not HTTP (`ch11-wall`);
- `veil get` against example.com, cloudflare.com, www.google.com and
  github.com, each page fetched again by `curl -s` with veil's User-Agent and
  compared line by line by `pagediff.py` (`ch11-sites`, and the full log for
  example.com in `ch11-get-example`);
- a server veil cannot talk to: `openssl s_server -groups P-256` on port 8444
  (`ch11-p256`);
- `veil serve` on 127.0.0.1:8443 with chapter 9's authority and localhost
  certificate, reached by curl with and without `--cacert`, by `openssl
  s_client -tls1_3` (once plainly, once through a HelloRetryRequest) and by
  a headless Chromium (`ch11-clients`, `ch11-serve`, `ch11-browser` and the
  screenshot `ch11-browser-mac.png`);
- twig cloning octocat/Hello-World through `veil proxy`, then `git fsck
  --full` (`ch11-twig`);
- handshake times of `veil get` and curl, against veil serve and against
  example.com, the median of `RUNS` runs (15 by default) (`ch11-timing`);
- `cargo test` for the HTTP and TLS modules (`ch11-tests`).

```
bash code/ch11-https/run.sh              # everything
OFFLINE=1 bash code/ch11-https/run.sh    # only the steps on 127.0.0.1
```

It needs Rust, python3, curl, `nc` and openssl 3 (Homebrew's `openssl@3`
on a Mac, apt's `openssl` on Linux). Scratch files go to
`code/lab/out/ch11/`.

**The network.** The wall, the four sites, twig and the example.com timing
need https://example.com and https://github.com; every network step has a
timeout. Without the network (or with `OFFLINE=1`) the script says so and
runs the local steps only. Pages from Google and GitHub change with every
request, so `ch11-sites` lists the lines that differ instead of failing.

**The servers.** `run.sh` checks that ports 8443, 8444 and 8080 are free,
waits for each server's "serving" line instead of connecting to test it,
and stops every server it starts, even when a step fails.

**The roots.** On a Mac, `run.sh` exports the system's roots with
`security find-certificate -a -p
/System/Library/Keychains/SystemRootCertificates.keychain`; on Linux it
reads `/etc/ssl/certs/ca-certificates.crt`. Nothing is added to any
keychain or trust store.

**The browser (optional).** `browser.cjs` drives Playwright's headless
Chromium: `npm install -g playwright && npx playwright install chromium`.
If Playwright's expected browser build is missing, point `CHROME` at the
Chromium executable you have. The browser trusts our localhost key through
`--ignore-certificate-errors-spki-list`, for that one process only, with a
temporary profile. Without Playwright the step is skipped with a message.

**twig (optional).** Build twig from the Git book's repository (tag
`ch13`, `cargo build --release` in `code/twig`) and set `TWIG` to the
binary, or put `twig` on the PATH. Without it the step is skipped with a
message.
