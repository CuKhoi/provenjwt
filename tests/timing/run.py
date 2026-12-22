"""Looks for timing leaks in the signature comparison, in the manner of dudect (Welch's t-test).

    bazel build //tests/timing:all
    python3 -I tests/timing/run.py bazel-bin/tests/timing/dev bazel-bin/tests/timing/o3

`same_bytes` stops at the first difference, so it is the control: the test must find its leak.
A pass means that no leak was found at this resolution. It does not prove that there is none.
"""
import math
import statistics
import subprocess
import sys

RUNS = 5
LIMIT = 4.5  # dudect's threshold for |t|
CALLS = [64, 64, 1, 1, 64]  # per sample, as in main.rt
NAMES = ["same_bytes", "same_secret", "verify", "verify", "same_secret"]
PLACES = [("first vs last byte", 1, 2), ("equal vs first byte", 0, 1), ("noise: first vs first", 1, 3)]
PAIRS = [
    PLACES,
    PLACES,
    # An accepted token has its claims checked too, so `verify` rightly takes longer on it.
    [PLACES[0], PLACES[2]],
    [("key: zeros vs mixed", 0, 1), ("key: ones vs mixed", 2, 1), ("noise: key vs same key", 1, 3)],
    [(f"byte 0 vs byte {i % 32}", 0, i) for i in range(1, 33)],
]


def welch(a, b):
    gap = statistics.fmean(a) - statistics.fmean(b)
    return gap, gap / math.sqrt(statistics.variance(a) / len(a) + statistics.variance(b) / len(b))


def measure(binary):
    """For each function and pair, the gap in ns per call and t."""
    times = {}
    for line in subprocess.run([binary], capture_output=True, check=True, timeout=300).stdout.split(b"\n")[:-1]:
        function, kind, time = map(int, line.split())
        times.setdefault(function, []).append((kind, time))
    found = {}
    for function, samples in times.items():
        # Interrupts make a long tail. The cut is the same for every class.
        cut = sorted(t for _, t in samples)[len(samples) * 9 // 10]
        kinds = [[t for k, t in samples if k == kind and t <= cut] for kind in range(1 + max(k for k, _ in samples))]
        for name, a, b in PAIRS[function]:
            gap, t = welch(kinds[a], kinds[b])
            found[NAMES[function], name] = (gap / CALLS[function], t)
    return found


def main():
    failed = False
    for binary in sys.argv[1:]:
        runs = [measure(binary) for _ in range(RUNS)]
        print(binary)
        for key in runs[0]:
            gaps = [run[key][0] for run in runs]
            # A real leak shows in most runs, and in the same direction.
            signs = [math.copysign(1, run[key][1]) for run in runs if abs(run[key][1]) > LIMIT]
            leaks = abs(sum(signs)) > RUNS / 2
            expected = key[0] == "same_bytes" and "noise" not in key[1]
            failed |= leaks != expected
            print(f"  {key[0]:12} {key[1]:22} {statistics.median(gaps):+9.3f} ns/call  "
                  f"t = {' '.join(f'{run[key][1]:+.1f}' for run in runs)}  "
                  f"{'LEAK' if leaks else 'none found'}{'' if leaks == expected else '  <-- UNEXPECTED'}")
    sys.exit(failed)


main()
