# Delivery kit

How to deliver each offer in [audit-offer.md](audit-offer.md), from the first email to the last. Internal working notes: customers get the outputs, not this page. Never commit a customer's name, configs or report to this repository.

## Before the first customer

These need a person. Nothing in the repository can do them.

- [ ] Send a test message to alec@room23.net from another account and reply to it.
- [ ] Set up how you send invoices: one for the fixed fee, sent after scope is agreed. The templates below assume it is paid in full before the clock starts.
- [ ] Have a lawyer read the engagement terms below, and decide who the contracting party is.
- [ ] Decide where customer files live and when they are deleted. The terms below say 30 days after delivery.
- [ ] Generate a sealing key once, and keep it in a password manager: `python3 -c "import secrets; print(secrets.token_hex(32))"`. Export it as `AGENT_GATEWAY_HMAC_KEY` when you write or verify a report.
- [ ] Do one full run of each offer on your own MCP setup.

## Every engagement

1. **Fit.** Check the request against the offer's limits. Too big: say so and quote the right offer.
2. **Intake.** Send the intake reply. If a real credential arrives, stop, tell them to rotate it, and delete the message.
3. **Clock.** When the intake is usable and payment is in, send the clock email with the date and time due.
4. **Deliver**, then ask one question: what was unclear?

## MCP Quick Check, $149, 48 hours

Needs: up to 5 server configs with secrets removed, and the `tools/list` result of each server. If they cannot export one, ask for each tool's name, description and input schema as JSON.

```bash
# customer/mcp.json and customer/tools/<server name>.json
agent-gateway quick-check --config customer/mcp.json --tools-dir customer/tools --out-dir customer/report
agent-gateway verify customer/report
```

Then the paid part, by hand:

- Read every tool description. Correct any class the name got wrong.
- Remove false flags and rewrite the top five fixes for this customer. Keep the fix list to one page.
- Editing `quick-check.md` breaks its seal. Put your edited version in the email as the cover note, and leave the sealed directory as generated.
- `within_offer_scope: false` means more than 5 servers or 60 tools.

## MCP Server Security Review, $950, 3 business days

Needs: read access to the repository or a zip, and a test configuration with test data.

- Day 1: run `quick-check` on the test config. Read the code: how each tool validates input, builds paths, URLs and SQL, handles secrets, and checks who is calling.
- Day 2: run the server behind `agent-gateway proxy` with test data on your own machine, log-only. Try each finding. Write down the input and what happened.
- Day 3: write findings by severity, each with file and line, the input that shows it, and a concrete fix. Say what you did not test.
- After: a 30-minute walkthrough, and one re-test of fixed high or critical findings within 30 days. Put that date in your calendar.

## Agent-Gateway Guardrail Drop-In, $1,500, 5 business days

Needs: the tool list, repository access, and the client config. Servers must run over stdio, or through a stdio bridge the customer already uses. Follow [docs/mcp-proxy.md](../docs/mcp-proxy.md).

- Day 1: `proxy-init` per server. One `session` name for all of them. `classify-tools` with the customer, who approves each read.
- Day 2: allow and deny lists and argument rules. Run it log-only against their test setup.
- Day 3: `proxy-test` cases: every rule they care about, and the everyday calls that must keep working. Add the CI job.
- Day 4: open the pull request: policies, registry, cases, listings, CI job, and a runbook copied from the guide with their paths, how to read the log, how to switch a rule on, and how to undo it.
- Day 5: 30-minute handover. `enforce` stays `[]` unless they approved rule codes in writing. Their team merges and switches rules on.
- After: 14 days of fixes for configuration issues.

## Email templates

**Intake reply**

> Thanks for getting in touch. To start the {{offer}} (${{fee}}, fixed) I need: {{needs}}. Please remove all secrets first; I never need a real credential. Once I have it, I will reply to confirm whether the work fits the offer. If it does, an invoice for the fixed fee follows, paid in full before work starts. Terms: {{terms}}. The {{clock}} clock starts once the invoice is paid and a usable intake is in, and I will confirm the due time.

**Clock started**

> I have everything I need. You will have the {{deliverable}} by {{due}}. In scope: {{scope}}. Not in scope: {{out_of_scope}}.

**Quick Check delivery**

> Your MCP Quick Check is attached. Fix these first: 1. {{fix_1}} 2. {{fix_2}} 3. {{fix_3}}. The folder has the full list, a class for every tool, SARIF for GitHub code scanning, and a fingerprint of each tool so you can spot later changes. This is a review of what your configs allow, not a penetration test or a certification. What was unclear?

**Too big for the offer**

> This is {{count}}, and the {{offer}} covers {{limit}}. I can do {{subset}} at the listed fee, or {{other_offer}} fits better. Which would you like?

## Engagement terms (draft, not legal advice)

Have a lawyer review this before you use it.

> 1. **Service.** {{provider}} will deliver the {{offer}} as described at {{offer_link}} on the date of this agreement, for a fixed fee of ${{fee}}, paid before work starts.
> 2. **Clock.** The delivery time starts when payment and a complete intake are both received.
> 3. **Customer materials.** The customer confirms it may share what it sends, and removes credentials and personal data first. {{provider}} uses the materials only for this service, keeps them confidential, and deletes them 30 days after delivery.
> 4. **What this is not.** A review of the materials supplied at one point in time. Not a penetration test, a certification, legal advice, or a promise that no other problem exists.
> 5. **Decisions.** The customer decides which recommendations and rules to apply, and deploys them itself.
> 6. **Refund.** If {{provider}} misses the delivery time for reasons within its control, the customer may ask for a full refund instead of the delivery.
> 7. **Liability.** Limited to the fee paid, as far as the law allows.
> 8. **Open source.** The software stays under Apache 2.0. The written deliverable belongs to the customer once paid.
