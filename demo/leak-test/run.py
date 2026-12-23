"""Read one pod's logs four ways and count which secrets survive. Usage: run.py CONTEXT

Needs uvx and kubectl. CONTEXT must also be the current context, because kubernetes-mcp-server uses that one.
"""

import asyncio
import os
import re
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

from cases import CASES
from mcp import ClientSession, StdioServerParameters, stdio_client

POD, NAMESPACE = "leaky-app", "leak-test"

# The scrubber most people would write first.
THREE_REGEXES = [
    (re.compile(r"(AKIA[0-9A-Z]{16})"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)"), "[REDACTED_JWT]"),
    (
        re.compile(r"(?i)(password|secret|token|api_key|apikey)\s*[:=]\s*['\"]?([^\s'\"\\]+)"),
        r"\1=[REDACTED]",
    ),
]


def three_regexes(text: str) -> str:
    for pattern, replacement in THREE_REGEXES:
        text = pattern.sub(replacement, text)
    return text


def kubectl_logs(context: str) -> str:
    return subprocess.run(
        ["kubectl", "--context", context, "-n", NAMESPACE, "logs", POD],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


async def call(command: list[str], tool: str, arguments: dict) -> tuple[str, str]:
    params = StdioServerParameters(command=command[0], args=command[1:], env=dict(os.environ))
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        info = (await session.initialize()).server_info
        result = await session.call_tool(tool, arguments)
        text = "\n".join(block.text for block in result.content)
        if result.is_error:
            raise RuntimeError(text)
        return text, f"{info.name} {info.version}"


async def main(context: str) -> None:
    raw = kubectl_logs(context)
    popular, popular_name = await call(
        ["uvx", "kubernetes-mcp-server==0.2.0", "--config", str(Path(__file__).with_name("k8s-mcp.toml"))],
        "pods_log",
        {"name": POD, "namespace": NAMESPACE},
    )
    safe, safe_name = await call(
        ["uvx", "mcp-k8s-safe-triage==0.1.0", "--context", context],
        "get_scrubbed_pod_logs",
        {"pod_name": POD, "namespace": NAMESPACE},
    )
    outputs = {"kubectl": raw, "k8s-mcp": popular, "3-regex": three_regexes(raw), "safe-triage": safe}
    print(
        f"k8s-mcp = {popular_name}, read_only = true\nsafe-triage = {safe_name}\nmcp client {version('mcp')}\n"
    )
    print(f"{'case':<22}" + "".join(f"{name:<13}" for name in outputs))
    for name, _, secret in CASES:
        assert secret in raw, name
        print(
            f"{name:<22}" + "".join(f"{'LEAKED' if secret in out else 'ok':<13}" for out in outputs.values())
        )
    counts = [sum(secret in out for _, _, secret in CASES) for out in outputs.values()]
    print(f"{'leaked':<22}" + "".join(f"{f'{n} of {len(CASES)}':<13}" for n in counts))
    print("\n--- what safe-triage returned ---\n" + safe)


asyncio.run(main(sys.argv[1]))
