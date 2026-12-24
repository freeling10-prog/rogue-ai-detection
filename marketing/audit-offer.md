# AgentGate services

Three fixed-fee services for teams that ship AI agents or MCP tools and need to know which tools the model can still call after it reads something it did not write.

**Live interactive demo (public, no login):** <https://freeling10-prog.github.io/rogue-ai-detection/> · Source: [github.com/freeling10-prog/rogue-ai-detection](https://github.com/freeling10-prog/rogue-ai-detection) · Book: [alec@room23.net](mailto:alec@room23.net?subject=Book%20MCP%20Quick%20Check)

The open-source lab in this repository stays Apache 2.0. This page is a paid service: a person's time and a written deliverable. Paying does not buy a different license to the code, and there is no proprietary module in the tree. The free GitHub Action remains free.

This is not a penetration test, not a red team, and not a certification. It is not legal advice.

## Offers

| Offer | Fee | Clock | Scope |
| --- | --- | --- | --- |
| **MCP Quick Check** | **$149** | 48 hours from a usable config | Up to 5 MCP server configs (`mcp.json`, `claude_desktop_config.json`, as loaded by Claude Code, Claude Desktop or Cursor) and 60 tool definitions, secrets removed. Each tool classed as read, write, send or credential use, with flags for plaintext tokens, over-broad scopes, and tools that read untrusted content and can also write or send. SARIF 2.1.0 findings and SHA-256 pins on each tool's name, description and input schema, in one HMAC-SHA256-sealed evidence packet (the same generator as the public sample packet). A 2-hop toxic-combination map and a one-page fix list, top 5 first. Not included: code review, runtime testing, access to your systems, applying fixes. Mailto subject: `Book MCP Quick Check`. |
| **MCP Server Security Review** | **$950** | 3 business days from repo access (or a source zip) and a test configuration | One MCP server, up to 15 tools. Code and tool-definition review, with descriptions read the way the model reads them: injection surfaces, over-broad tools, missing input validation, path, URL and SQL argument risks, secrets handling, auth and scoping. A local lab run through the `agent-gateway` validators on loopback with test data, never production. Findings ranked by severity, each with a concrete fix, plus SARIF 2.1.0. A 30-minute walkthrough and one re-test of fixed high or critical findings within 30 days. Not included: live production testing, a pentest of surrounding infrastructure, social engineering, compliance attestation. Fixes are recommendations. Mailto subject: `Book MCP Server Security Review`. |
| **Agent-Gateway Guardrail Drop-In** | **$1,500** | 5 business days from the tool list and repo access | Up to 3 MCP servers, 30 tools, one agent harness. Servers must run over stdio, or through a stdio bridge you already use. The `agent-gateway` MCP proxy configured with allow and deny lists, argument validators (path, URI egress, SQL), and toxic-combination rules for an untrusted read that can reach a write or a send. **Log-only by default**: decisions are logged, not enforced. Only deterministic rules you approve in writing are enforced, and only your team switches them on. A SHA-256 hash-chained decision log with `verify`, and a CI job that exports SARIF and fails on policy regressions. Delivered as a pull request and a runbook. Your team reviews, merges and deploys; nothing is deployed on your hosts by AgentGate. A 30-minute handover and 14 days of fixes for configuration issues. Not included: custom validator development, production on-call, SIEM integration. Mailto subject: `Book Agent-Gateway Guardrail Drop-In`. |

Fixed fees. Not a penetration test, a certification or legal advice. The reference gateway stays Apache-2.0.

No client list, testimonial, or certification is claimed. What you can check before booking is the public repository and the live demo. Every deliverable says it is not a penetration test, a certification, or legal advice.

## Clock

Each offer's clock starts once its invoice is paid and a usable intake is in, not at the first email. If the intake is incomplete, we say so and the clock starts once the invoice is paid and a usable intake is in.

- MCP Quick Check: 48 hours from payment and a usable config.
- MCP Server Security Review: 3 business days from payment, repo access (or a source zip) and a test configuration.
- Agent-Gateway Guardrail Drop-In: 5 business days from payment, the tool list and repo access.

## What you receive

- **MCP Quick Check:** each tool classed as read, write, send or credential use, with flags for plaintext tokens, over-broad scopes, and tools that read untrusted content and can also write or send; SARIF 2.1.0 findings and SHA-256 pins on each tool's name, description and input schema, in one HMAC-SHA256-sealed evidence packet; a 2-hop toxic-combination map; a one-page fix list, top 5 first.
- **MCP Server Security Review:** findings ranked by severity, each with a concrete fix, plus SARIF 2.1.0; a 30-minute walkthrough; one re-test of fixed high or critical findings within 30 days.
- **Agent-Gateway Guardrail Drop-In:** a pull request and a runbook with the proxy configuration, a SHA-256 hash-chained decision log with `verify`, and a CI job that exports SARIF and fails on policy regressions; a 30-minute handover; 14 days of fixes for configuration issues.

Approximate MITRE ATLAS ids are labeled approximate wherever they appear. No detection-rate claim about your product.

## In scope

- **MCP Quick Check:** up to 5 MCP server configs and 60 tool definitions you send, secrets removed.
- **MCP Server Security Review:** one MCP server, up to 15 tools: code and tool-definition review, and a local lab run through the `agent-gateway` validators on loopback with test data.
- **Agent-Gateway Guardrail Drop-In:** up to 3 MCP servers (stdio, or behind a stdio bridge you already use), 30 tools and one agent harness: allow and deny lists, argument validators (path, URI egress, SQL), and toxic-combination rules.

## Out of scope

- **MCP Quick Check:** code review, runtime testing, access to your systems, applying fixes.
- **MCP Server Security Review:** live production testing, a pentest of surrounding infrastructure, social engineering, compliance attestation. Fixes are recommendations.
- **Agent-Gateway Guardrail Drop-In:** custom validator development, production on-call, SIEM integration.
- For every offer: deploying `agent-watch` or `agent-gateway` on your hosts or on a public address; blocking your users, freezing a key outside the lab registry, or turning on `--webhook-deliver` toward your Slack; any statement that you "pass" ATLAS, OWASP, NIST, or a customer's questionnaire; legal advice, insurance language, or a SOC 2 / ISO control mapping.

If you ask what was caught in the wild: this repository has no wild deployment. The honeypot default is `127.0.0.1`. Web findings are leads for a person. Contact with a honeypot is not intent.

## Lab limits that stay in every deliverable

- Default bind is `127.0.0.1`. This engagement does not ship a public honeypot.
- The web honeypot is human-review only. It does not auto-block a visitor.
- Freeze applies only to keys registered in the lab registry, for 15 minutes. An unregistered key is not frozen.
- ATLAS mappings are approximate. They are not a certification.

## How to book

Email [alec@room23.net](mailto:alec@room23.net?subject=Book%20MCP%20Quick%20Check) with the subject **Book MCP Quick Check**, or the offer's own subject: **Book MCP Server Security Review** or **Book Agent-Gateway Guardrail Drop-In**. You can book in that message and reply in the same thread with the intake. There is no separate scheduling site.

Attach or paste:

- Tool names and argument shapes. No secrets and no customer payloads.
- Where each tool's input can come from untrusted content (a web page, a ticket, an MCP tool description, or something else you name).
- Which offer you want: MCP Quick Check ($149), MCP Server Security Review ($950), or Agent-Gateway Guardrail Drop-In ($1,500).
- The reviewer's role, if you want the deliverable addressed to a function. A name is optional.

Alec replies to confirm scope, then sends an invoice for the fixed fee, paid in full before work starts.

We do not take production credentials. We do not install anything in your production environment. Reply first. The clock starts once the invoice is paid and the intake is in, not when the email arrives.

**Free alternative**, if you only want the lab to run on logs you already have: the Apache 2.0 GitHub Action [`.github/workflows/atlas-agent-audit.yml`](../.github/workflows/atlas-agent-audit.yml) in [this repository](https://github.com/freeling10-prog/rogue-ai-detection). That action does not bind a port and does not write the deliverables described above. The paid work is the written deliverable and a person's time; the code stays free either way.
