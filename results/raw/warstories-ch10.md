# War stories, chapter 10

## The probe that used up the server

`run.sh` first checked that `openssl s_server` was ready by opening a TCP
connection to its port. s_server runs with `-naccept 1` (serve one connection,
then exit), so the probe was its one connection: the real client then got
"Connection refused" and s_server's log showed `CONNECTION FAILURE ...
unexpected eof while reading`. Fix: wait for the line `ACCEPT` in s_server's
own output instead of connecting.

## openssl's defaults are not the chapter's handshake

The first capture with `openssl s_client -connect localhost:8443 -tls1_3`
negotiated TLS_AES_256_GCM_SHA384 (s_client offered 13 02, 13 03, 13 01) and
its ClientHello had no server_name extension at all. Both are defaults of
OpenSSL 3.6.2's s_client, not of TLS. The chapter's capture passes
`-ciphersuites TLS_AES_128_GCM_SHA256` and `-servername localhost`, so the
ClientHello it dissects offers exactly what veil offers.

## Messages nobody asked for

RFC 9846 (section 4.7.1) lets a server send its type-4 messages only if the
client's hello contained psk_key_exchange_modes. veil's ClientHello does not,
and s_server 3.6.2 sent two anyway, right after veil's Finished. RFC 8446 had
no such condition, so OpenSSL is following the older text. veil's `receive`
skips handshake messages after the handshake, as RFC 9846 tells a client that
does not reconnect to do; `veil connect` prints
`skipped handshake messages of type 4, 4`.

## Reading an RFC as data

`examples/rfc8448.rs` reads RFC 8448's own text. Its first version found
"3.  Simple 1-RTT Handshake" in the table of contents, not at the section, so
it read nothing; the fix is to search for the heading on a line of its own.
The second slip: the client's first "send handshake record" in the trace is
the ClientHello, not the Finished, so the first comparison of the client's
Finished record printed the ClientHello's bytes as "the RFC's". 40 of 41
values matched; the 41st matched once the lookup took the second record.
