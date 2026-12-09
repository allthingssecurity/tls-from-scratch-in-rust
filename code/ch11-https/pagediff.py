"""Where two copies of a page differ: the number of changed lines, and the
first three changes, each cut to the part that differs with a little
context on either side.
  python3 pagediff.py veil.html curl.html"""
import difflib
import sys


def spot(a, b, context=24, width=64):
    """The differing middle of two lines, with `context` characters around."""
    p = 0
    while p < min(len(a), len(b)) and a[p] == b[p]:
        p += 1
    s = 0
    while s < min(len(a), len(b)) - p and a[-1 - s] == b[-1 - s]:
        s += 1
    lo = max(0, p - context)
    return (a[lo:len(a) - s + context][:width], b[lo:len(b) - s + context][:width])


a = open(sys.argv[1], "rb").read().decode("utf-8", "replace").splitlines()
b = open(sys.argv[2], "rb").read().decode("utf-8", "replace").splitlines()
ops = [o for o in difflib.SequenceMatcher(None, a, b).get_opcodes() if o[0] != "equal"]
changed = sum(max(i2 - i1, j2 - j1) for _, i1, i2, j1, j2 in ops)
print(f"   {changed} of {len(a)} lines differ; the first 3 changes:")
for _, i1, i2, j1, j2 in ops[:3]:
    x, y = spot(a[i1] if i1 < i2 else "", b[j1] if j1 < j2 else "")
    print(f"   veil {x!r}")
    print(f"   curl {y!r}")
