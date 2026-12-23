"""Time the first version of the key=value pattern against the released one on a crafted log line."""

import re
import time

KEYS = r"(?:password|passwd|secret|token|api[_-]?key)"
VALUE = r"\s*[:=]\s*\S+"
WITH_PREFIX = re.compile(rf"\b[\w.-]*{KEYS}{VALUE}", re.IGNORECASE)  # tries to capture the DB_ in DB_PASSWORD
WITHOUT_PREFIX = re.compile(rf"{KEYS}{VALUE}", re.IGNORECASE)

for size in (2_500, 5_000, 10_000, 20_000):
    line = "a." * (size // 2)
    timings = []
    for pattern in (WITH_PREFIX, WITHOUT_PREFIX):
        start = time.perf_counter()
        pattern.sub("", line)
        timings.append(time.perf_counter() - start)
    print(f"{size:>6} chars   with prefix {timings[0]:8.3f}s   without {timings[1]:8.5f}s")
