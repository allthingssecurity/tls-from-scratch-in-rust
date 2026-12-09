# Chapter 2: A cipher you can reuse: AES

The chapter's runs, repeated by one script:

    bash code/ch02-aes/run.sh

It builds veil (code/veil) with `--release` and then:

- shows chapter 1's `veil encrypt` refusing a 16-byte key for a 54-byte note;
- encrypts FIPS 197 Appendix B's block with `veil aes encrypt` and with
  `openssl enc -aes-128-ecb -nopad`, and decrypts it back;
- prints `veil aes trace` for the 2001 edition's Appendix C.1 and compares
  all 52 lines with `fips197-2001-c1.txt` (copied from that standard);
- prints the S-box veil computes and runs the aes unit tests;
- runs the `aes_avalanche` and `aes_speed` examples, and `openssl speed`
  with and without the CPU's AES instructions;
- encrypts a 64-byte ledger and a 256 x 256 padlock picture block by block
  (ECB), checks both against openssl, decrypts them back, and writes the
  picture before and after as PNG.

`picture.py` (Python standard library only) draws the padlock as a PGM file
and turns PGM files into PNG. All keys are FIPS 197's example keys, so every
byte repeats on any machine; only the speeds differ. Scratch files go to
code/lab/out/ch02/; the outputs the chapter quotes go to
results/raw/ch02-*-mac.txt (or -linux.txt) and the two PNGs. The script
exits non-zero if veil and a referee disagree.
