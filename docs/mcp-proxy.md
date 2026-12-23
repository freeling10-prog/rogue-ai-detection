# Run the AgentGate proxy in front of an MCP server

The proxy is a program your MCP client starts instead of the server. It starts the server, passes messages both ways, and logs a decision for every tool call. **It blocks nothing until you name rules to enforce.**

It works with stdio servers. A remote (HTTP) server needs a stdio bridge in front of it.

## 1. Install and write a policy

```bash
pip install ./agent-gateway        # from a checkout of this repository; no third-party packages
agent-gateway proxy-init --server crm -- npx -y your-crm-mcp-server@1.2.3 > crm.policy.json
```

`proxy-init` starts the server once, lists its tools, and writes a log-only policy that allows and pins exactly those. Edit it:

```json
{
  "server": "crm",
  "session": "support-agent",
  "enforce": [],
  "allow_tools": ["lookup_contact", "send_note", "run_report"],
  "deny_tools": ["delete_contact"],
  "pins": {"lookup_contact": "<sha256 from proxy-init>"},
  "arguments": {
    "run_report": {
      "sql": {"kind": "read_only_sql"},
      "file": {"kind": "path", "roots": ["/srv/reports"]},
      "callback": {"kind": "url", "hosts": ["api.example.com"]}
    }
  }
}
```

- `session`: give every proxy of one agent the same name. Untrusted content read through one server then counts when another server is asked to write or send. Without it each server is judged alone.
- `pins`: with this field, a tool that is not pinned, or whose definition changed, breaks the `tool_definition_changed` rule. Delete the field to turn that off.
- A misspelled field stops the proxy from starting.

Tell the gateway which tools only look things up, or it treats each as a write after untrusted content: `agent-gateway classify-tools --server crm --registry registry.json --tools tools.json`. Start from a copy of `agent-gateway/config/agents.json` as `registry.json`.

## 2. Point the client at it

```json
{
  "mcpServers": {
    "crm": {
      "command": "agent-gateway",
      "args": ["proxy", "--policy", "/abs/path/crm.policy.json", "--registry", "/abs/path/registry.json",
               "--", "npx", "-y", "your-crm-mcp-server@1.2.3"]
    }
  }
}
```

**To undo it**, put the original `command` and `args` back and restart the client.

## 3. Read the log

Each run writes one file to `~/.local/state/agent-gateway/proxy-logs/` (or `--log FILE`). `ALLOW` passed, `WOULD_DENY` passed but broke a rule, `DENY` was blocked.

```bash
grep WOULD_DENY crm-*.jsonl
agent-gateway verify crm-20261223T180000Z-4242.jsonl
```

`verify` finds a line that was edited, dropped from the middle, or reordered. It cannot tell that lines were cut from the end, or that the whole file was rewritten. The log holds tool names the server listed, rule codes and times. It holds no arguments and no results.

## 4. Switch rules on

Add the codes you approve to `enforce`, or `"all"`, and restart the client.

| Code | Blocks |
| --- | --- |
| `tool_denied`, `tool_not_allowed` | tools on the deny list, or missing from the allow list; also hides them from the model |
| `tool_definition_changed` | a tool that is not the one you pinned |
| `argument_refused` | an argument that breaks its path, URL or SQL rule |
| `post_taint_outbound_gated` | a write or send after untrusted content was read |

Other codes come from the gateway's own guards and appear in the log when they fire. Start with the lists, and add `post_taint_outbound_gated` after a week of logs shows which calls it would stop. There is no approval prompt in the proxy: an enforced rule refuses the call.

## 5. Keep it from regressing

`proxy-test` replays short conversations against the policy and exits 1 when a decision differs, a pinned tool changed, or an allowed tool is gone.

```json
[
  {"name": "a note after reading a contact is stopped",
   "steps": [
     {"tool": "lookup_contact", "arguments": {"email": "a@example.com"}, "result": "found", "expect": "allow"},
     {"tool": "send_note", "arguments": {"body": "hi"}, "expect": "deny", "code": "post_taint_outbound_gated"}]},
  {"name": "delete is off", "steps": [{"tool": "delete_contact", "expect": "deny", "code": "tool_denied"}]}
]
```

```yaml
name: agentgate-policy
on: [pull_request]
permissions: {contents: read, security-events: write}
jobs:
  policy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {python-version: "3.12"}
      - run: pip install "agent-gateway @ git+https://github.com/freeling10-prog/rogue-ai-detection@<commit>#subdirectory=agent-gateway"
      - run: agent-gateway proxy-test --policy crm.policy.json --tools crm.tools.json --cases crm.cases.json --registry registry.json --sarif policy.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: {sarif_file: policy.sarif}
```

The job checks the saved `crm.tools.json`, not the live server. Save a new listing when you upgrade the server.

## Limits

- Text rules only: a path rule does not follow symlinks on the server, a URL rule does not resolve DNS or follow redirects, and the SQL rule is a keyword check. Keep the database role read-only.
- Linked proxies share that untrusted or sensitive data was read, not the data. A secret read through one server is recognised only on that server.
- The proxy sees MCP traffic only. An agent's built-in shell or file tools do not pass through it.
- The server still runs with your user's permissions. This is not a sandbox, a penetration test or a certification.
