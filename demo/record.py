"""Run the demo commands for real and write an asciinema recording. Usage: record.py OUT.cast

Needs K8S_CONTEXT set, leaky-pod.yaml applied, and the package installed. Then: agg OUT.cast demo.gif
"""

import json
import subprocess
import sys

STEPS = [
    ("# Raw pod logs. Paste these into an LLM and the credentials go with them.", 0.8),
    ("kubectl logs payments-api", 3.5),
    ("# The same logs through mcp-k8s-safe-triage.", 0.8),
    ("python demo/call_tool.py get_scrubbed_pod_logs pod_name=payments-api", 4),
    ("# And why is it failing?", 0.8),
    ("python demo/call_tool.py diagnose_failing_pods", 6),
]
PROMPT = "\x1b[1;32m$\x1b[0m "


def main(path: str) -> None:
    clock, events = 0.5, [[0.1, "o", PROMPT]]
    for command, pause in STEPS:
        comment = command.startswith("#")
        if comment:
            events.append([round(clock, 3), "o", "\x1b[36m"])
        for char in command:
            clock += 0.025
            events.append([round(clock, 3), "o", char])
        clock += 0.4
        output = ""
        if not comment:
            argv = [sys.executable if a == "python" else a for a in command.split()]
            output = subprocess.run(argv, capture_output=True, text=True, check=True, timeout=30).stdout
        events.append([round(clock, 3), "o", "\x1b[0m\r\n" + output.replace("\n", "\r\n")])
        if not comment:
            events.append([round(clock, 3), "o", "\r\n"])
        clock += pause
        events.append([round(clock, 3), "o", PROMPT])
    with open(path, "w") as f:
        f.write(json.dumps({"version": 2, "width": 92, "height": 34}) + "\n")
        f.writelines(json.dumps(e) + "\n" for e in events)


main(sys.argv[1])
