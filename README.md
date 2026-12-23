# mcp-k8s-safe-triage

A read-only MCP server for Kubernetes and EKS troubleshooting. It redacts credentials from logs, events and
errors before they reach the model.

Works with any MCP client that runs stdio servers: Claude Desktop, Claude Code, Cursor, Kiro, or your own agent.

![Raw pod logs show a database password and an API key; the same logs through the server have both redacted](https://raw.githubusercontent.com/remusk2/mcp-k8s-safe-triage/main/demo/demo.gif)

Real output from a kind cluster, with made-up credentials. The files to reproduce it are in [`demo/`](https://github.com/remusk2/mcp-k8s-safe-triage/tree/main/demo).

## Quick start

You need [uv](https://docs.astral.sh/uv/) and a working kubeconfig. Add this to your client's MCP config
(`claude_desktop_config.json` for Claude Desktop, `.cursor/mcp.json` for Cursor):

```json
{
  "mcpServers": {
    "k8s-safe-triage": {
      "command": "uvx",
      "args": ["mcp-k8s-safe-triage", "--context", "YOUR_CONTEXT"]
    }
  }
}
```

For Claude Code:

```bash
claude mcp add k8s-safe-triage -- uvx mcp-k8s-safe-triage --context YOUR_CONTEXT
```

List your contexts with `kubectl config get-contexts`. The context is required on purpose: the server never
falls back to whichever cluster you last used. Inside a cluster it uses the pod's service account instead.

If your kubeconfig calls a helper such as `aws`, desktop apps may not find it. Add an `env` block with a `PATH`
that includes it.

Then ask something like *"Why is checkout-api failing in the default namespace?"*

## Tools

| Tool | What it returns |
| --- | --- |
| `diagnose_failing_pods` | Crashing, pending, unready, failed or OOMKilled pods, with reasons and exit codes |
| `get_scrubbed_pod_logs` | Up to 200 recent log lines, including the previous crashed container |
| `get_namespace_warnings` | Latest Warning events, newest first |
| `check_node_capacity_and_pressure` | Node readiness, pressure, cordons, taints and allocatable resources |
| `audit_workload_identity_bindings` | IRSA or EKS Pod Identity per ServiceAccount, based on what running pods received |

## How it stays safe

```mermaid
flowchart LR
    Client[MCP client] <-->|stdio| Tools[5 diagnostic tools]
    Tools --> Guard[Read-only guard<br/>list_* and read_* only]
    Guard --> K8s[(Kubernetes API)]
    K8s --> Scrub[Scrubber]
    Scrub --> Client
```

- **No write path.** There are no mutating tools, and the API wrapper refuses any call that is not a list or a read.
- **Least-privilege role included.** [`deploy/readonly-rbac.yaml`](deploy/readonly-rbac.yaml) grants only what the
  tools use, with no access to Secrets or ConfigMaps. Use it so the cluster enforces read-only too.
- **One scrubber for everything.** Every result and Kubernetes error passes through it.

It redacts AWS access key IDs, JWTs, bearer and basic auth, private keys, GitHub and Slack tokens, `sk-` API keys,
passwords in URLs and command-line flags, cookies, card numbers, email addresses, and values next to names like `password`, `secret`, `token` or `api_key`,
including inside JSON.

### Limits

Redaction is pattern matching, so it is a safety net and not a guarantee. It will miss a secret logged with no
recognisable name or format, and other personal data such as names or addresses. Anything it misses goes to your
model provider, so fix apps that log secrets.

Pod logs are untrusted text and may try to steer the model. This server can't change the cluster, but other tools
connected to the same client might.

## Development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e . pytest ruff
pytest
ruff check . && ruff format --check .
```

## License

[Apache 2.0](LICENSE)
