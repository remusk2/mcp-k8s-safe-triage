"""Call one tool on the server and print the result: call_tool.py TOOL [key=value ...]"""

import asyncio
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters, stdio_client


async def main(tool: str, *pairs: str) -> None:
    server = StdioServerParameters(
        command=sys.executable, args=["-m", "mcp_k8s_safe_triage.server"], env=dict(os.environ)
    )
    async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        result = await session.call_tool(tool, dict(p.split("=", 1) for p in pairs))
    for block in result.content:
        try:
            print(json.dumps(json.loads(block.text), indent=2))
        except ValueError:
            print(block.text.rstrip())


asyncio.run(main(*sys.argv[1:]))
