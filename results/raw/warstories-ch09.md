# War stories, chapter 9

## run.sh stopped without a word on the first failure demo

The first full run of `code/ch09-certificates/run.sh` ended silently after printing one line of
`ch09-failures-mac.txt`. The cause: the helper that captures openssl's verdict ran `openssl verify ... | grep |
head` inside `$( )`. For a chain that is meant to fail, `openssl verify` exits with status 2; with `set -o
pipefail` the whole pipeline failed, and `set -e` ended the script at the assignment. The `fail` helper also
printed into the redirected results file, so nothing reached the terminal. Fix: `|| true` after the pipeline (the
verdict is checked on the next line anyway) and `fail` writes to stderr. Lesson for a checker's test script: a
referee that refuses is the expected case, so its exit status must not stop the script.

## The chain the sites send is not the chain veil uses

Every site sent one certificate more than veil needed (`not needed: [2]` or `[3]` in `ch09-chains-mac.txt`): the
root it chains to, signed again by an older root (GTS Root R4 by GlobalSign Root CA, Sectigo Root E46 by USERTrust
ECC, SSL.com's 2022 roots by AAA Certificate Services). It is there for machines whose trust store predates the
newer root. Because veil looks in the trust store first at every step, the climb ends one step earlier, at the
newer root the Mac already has, and the cross-signed copy is never checked.
