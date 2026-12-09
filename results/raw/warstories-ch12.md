# War stories, chapter 12

## black_box made the constant-time compare leak (2026-12-09, the Mac)

The first `veil::ct::eq` wrapped every step in `std::hint::black_box`
(`diff = black_box(diff | (x ^ y))`), to stop the optimiser from turning the
loop back into an early exit. `examples/compare_speed.rs` (7 runs of 10
million comparisons of two 16-byte tags, `--release`, Apple M4 Pro) measured
it, in ns per comparison, median (min-max):

```
first difference   !=        byte by byte    ct::eq
byte 0             1.50 (1.50-1.53)  0.58 (0.57-0.58)  9.66 (9.35-13.40)
byte 1             1.51 (1.50-1.52)  0.93 (0.92-0.93)  9.39 (9.31-9.67)
byte 7             1.50 (1.50-1.50)  2.30 (2.29-2.48)  9.24 (9.20-9.35)
byte 8             1.50 (1.50-1.50)  2.57 (2.54-3.71)  9.44 (9.36-9.74)
byte 15            1.50 (1.50-1.90)  5.06 (4.92-5.39)  7.93 (7.31-8.29)
none               1.27 (1.27-1.28)  5.38 (5.09-6.03)  5.67 (5.62-5.72)
```

The "constant-time" column was the slowest and not constant: 9.7 ns when
the tags differ at byte 0, 7.9 ns at byte 15, 5.7 ns when equal. black_box
forces `diff` through memory on every step, and the time then depended on
how long `diff` stayed zero. The cause inside the CPU is not proved here;
the measurement is. Without black_box the compiler turned the loop into
16-byte vector XORs and ORs, with branches only on the lengths (checked in
the assembly, `cargo rustc --release --lib -- --emit asm`), and the column
became flat: 1.76 to 1.78 ns for every row (results/raw/ch12-compare-mac.txt).
Lesson: the fix for a timing leak has to be measured too.

## Rust's `!=` on 16 bytes does not leak per byte here

`a != b` on two 16-byte slices took 1.50 ns wherever the first difference
was (byte 0 to 15), and 1.27 ns when equal: the standard library compares
slices of bytes with the C library's `memcmp`/`bcmp`, which on this Mac reads
16 bytes at once. So chapter 4's `check` leaks almost nothing per byte on
this machine; the byte-by-byte loop (0.58 ns at byte 0, about 0.3 ns more
per matching byte, 5.06 ns at byte 15) is what leaks, which is why the
chapter's server writes the comparison out byte by byte. Other machines and
other C libraries compare differently; a program cannot count on it.

## Medians were not enough; the fastest answer worked

The first guesstag kept, for each guessed value, the median of its answer
times. At 10 us per byte with 11 samples it recovered the whole tag in 2 of
3 runs; one run picked a wrong first byte (300c3717...). With the fastest
of the samples instead (noise only ever adds time) it succeeded 6 of 6 runs
at 10 us (11 and 21 samples). At 5 us per byte with 21 samples, neither
statistic was reliable (the fastest answer: 0 of 3 whole tags; the median:
1 of 3). The book uses the fastest answer, 21 samples, 10 us.
