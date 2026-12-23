# Leak test

One pod logs 24 lines, each with one made-up secret or personal detail. `run.py` reads those logs four ways and
counts what survives. Captured output is in [`transcript/`](transcript).

You need Docker, kind, kubectl, Python 3.11+ and uv.

```bash
kind create cluster --name leak-test
pip install mcp
./demo/leak-test/apply.sh kind-leak-test
python demo/leak-test/run.py kind-leak-test
python demo/leak-test/slow_regex.py
kind delete cluster --name leak-test
```

The cases were written before the first run and not changed afterwards. They come from the author of one of the tools
being compared, so add your own log lines to `cases.py` before drawing conclusions about your apps.
