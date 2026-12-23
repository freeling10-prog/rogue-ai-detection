# LA outreach sequence

Three email touches and three LinkedIn touches. The scope and the words you are allowed to use come from [ciso-outreach.md](ciso-outreach.md) and [audit-offer.md](audit-offer.md). Do not commit a company list or a per-company pitch. Send from `alec@room23.net`. Sign as Alec. Do not invent a title, a domain, or a scheduling link.

**Live interactive demo (public, no login):** <https://freeling10-prog.github.io/rogue-ai-detection/> · Source: [github.com/freeling10-prog/rogue-ai-detection](https://github.com/freeling10-prog/rogue-ai-detection) · Book: [alec@room23.net](mailto:alec@room23.net?subject=Book%20MCP%20Quick%20Check). This is a real, working GitHub Pages link — you may include it in a touch once the repository is public.

Do not send [ciso-outreach.md](ciso-outreach.md) as-is. That file is the scope source. This file is the sequence, with the live call to action filled in.

Personalization slots:

| Slot | Fill with |
| --- | --- |
| `{{first_name}}` | Their first name, from a page you actually opened. If you do not have it, use "there" or the role, not a guessed name. |
| `{{company}}` | Company name as it appears on the public page you cite. |
| `{{public_detail}}` | One fact from a public page you opened. One clause. |
| `{{role_hook}}` | Why that role would care. Do not add a new claim. |

Call to action, in every touch that asks for a reply:

- Offer page in the repo: `marketing/audit-offer.md`
- Public repo: `https://github.com/freeling10-prog/rogue-ai-detection`
- Mailto: `mailto:alec@room23.net?subject=Book%20MCP%20Quick%20Check`

They can reply with a tool inventory (names and argument shapes, no secrets, no customer payloads).

Standing rules for every touch. If a sentence conflicts with these, delete the sentence.

- Default bind `127.0.0.1`. No wild honeypot deployment.
- Honeypot output is human-review only. Contact is not intent.
- Freeze only registered lab keys, for 15 minutes. Unregistered keys are not frozen.
- The only real-model catch rate you may quote is **2 of 13**, labeled as our loopback archive. Do not put it in a subject line. Do not turn it into a percentage.
- ATLAS mappings are approximate. Not a certification.
- Lab figures you may quote, as same-author lab checks only: **57/57** collusion defence checks; **0** false denials in **750** benign decisions. Never pool them with 2 of 13 and never present them as a detection rate for the recipient. Do not quote a decision-time figure.
- Not a penetration test, not a red team of their customers, and not a statement that they pass ATLAS, OWASP, NIST, SOC 2, or ISO.
- No scare copy and no deadline copy. Lead with the $149 MCP Quick Check. The $950 MCP Server Security Review and the $1,500 Agent-Gateway Guardrail Drop-In are on `marketing/audit-offer.md`; name them only if the reader builds an MCP server or asks for enforcement.

## Email

Wait about three days between touches. Stop when they reply or when they decline.

### Touch 1 — the question

Subject: What can your agent's MCP tools still do after reading a web page?

Alternate subject: What your enterprise reviewer will ask about agent tool calls

Hello {{first_name}},

Enterprise reviews of agent products ask a concrete question: after the model reads something it did not write (a web page, a ticket, an MCP tool description), which tools can it still call, and who has to agree first?

I saw {{public_detail}} at {{company}}. {{role_hook}}

I answer that with a fixed-fee MCP Quick Check: $149, delivered 48 hours after a usable config arrives. You send up to 5 MCP server configs and their tool lists, secrets removed. You get each tool classed as read, write, send or credential use, the paths from outside text to a send or a write, and a one-page fix list. I do not install anything on your network, and I do not take credentials.

The one-page scope is `marketing/audit-offer.md` in https://github.com/freeling10-prog/rogue-ai-detection. It lists what is out of scope, including penetration tests and any "pass" claim.

If this is the wrong person, a pointer to the right one is enough.

Alec
alec@room23.net

### Touch 2 — what the note will and will not say

Subject: What the MCP Quick Check includes, and what it will not say

Hello {{first_name}},

A short follow-up on the MCP Quick Check for {{company}}.

Within 48 hours of a usable config, the report:

- Classes each tool as read, write, send or credential use, and lists where outside text can reach a private read and then a send or a write.
- Flags secrets in plain text, broad scopes, and packages that are not pinned to a version. It says where a secret is, never what it is.
- Gives a one-page fix list, top five first, and a fingerprint of each tool so you can see when one changes.

It is a review of what the configs allow. It does not say {{company}} passes ATLAS, OWASP, NIST, or a customer's questionnaire.

A sample report for a fictional vendor: https://freeling10-prog.github.io/rogue-ai-detection/sample_proof_packet.html

The full scope and the price are on `marketing/audit-offer.md`. Reply to this thread, or use mailto:alec@room23.net?subject=Book%20MCP%20Quick%20Check. Your configs and tool lists in the reply are enough to start.

Alec
alec@room23.net

### Touch 2 (alternate) — sample report

Use this in place of the Touch 2 above. Send only once the live site shows the trace inspector at `demo/#traces` and the sample report link resolves. Open both links yourself the day you send. Do not imply Apart Research endorses, reviewed, or ranked the work; it is our sprint submission. The figures below are same-author lab checks: quote them as that, never as a detection rate, and never pooled with the 2 of 13 archive.

Subject: A sample audit report you can open before replying

Alternate subject: Agent hand-offs and encoded leaks: a sample report from our sprint run

Hello {{first_name}},

A short follow-up on the MCP Quick Check for {{company}}, with something you can inspect instead of take on trust.

For Apart Research's AI collusion research sprint we pointed our open-source gateway at three ways agents can coordinate past a content filter: side channels, delegation laundering (a restricted agent handing work to a clean peer), and split or encoded leaks. Two things to open:

- Live trace inspector, six recorded traces including confused-deputy delegation and encoded canary exfiltration, all in your browser with no sign-in: https://freeling10-prog.github.io/rogue-ai-detection/demo/#traces
- Sample executive audit report (PDF) from that run: https://freeling10-prog.github.io/rogue-ai-detection/demo/sprint/collusion_sprint_report.pdf

In that run, 57 of 57 collusion defence checks passed, and 750 benign decisions had 0 false denials. Those are our own lab scenarios on one machine, not a benchmark and not a measure of {{company}}'s stack. The command that produced them is on the site if you want to run it yourself.

{{role_hook}} If useful, the $149 MCP Quick Check reviews the MCP configs and tool lists you choose to share. Reply with them (no secrets), or use mailto:alec@room23.net?subject=Book%20MCP%20Quick%20Check. Not a penetration test, and nothing is installed on your network.

Alec
alec@room23.net

### Touch 3 — close the loop

Subject: Closing the loop on the MCP Quick Check

Hello {{first_name}},

I will stop after this note unless you want the check.

If you do, reply with up to 5 MCP server configs and their tool lists, secrets removed. It is $149, fixed, 48 hours from a usable config. Scope and the out-of-scope list: `marketing/audit-offer.md` in https://github.com/freeling10-prog/rogue-ai-detection.

If the timing is wrong, no reply needed.

Alec
alec@room23.net

## LinkedIn

Connect only where you have a real public page for {{company}}. Keep the connection note at or under 200 characters after you fill the slots. LinkedIn often caps the note near 200.

### Touch 1 — connection note

Keep `{{public_detail}}` to a few words here. A full clause will break the 200-character cap.

{{first_name}}, I read {{company}}'s public note on {{public_detail}}. I check what an agent's MCP tools can still do after reading outside text. Scope if useful. — Alec

### Touch 2 — after they accept

Hello {{first_name}},

Thanks for connecting. {{role_hook}}

The offer is a written check of up to 5 MCP server configs, $149, 48 hours from a usable config. Not a pen-test and not a certification. Nothing is installed on your side.

Page: `marketing/audit-offer.md` in https://github.com/freeling10-prog/rogue-ai-detection

Or email alec@room23.net with the subject "Book MCP Quick Check". You can reply with the configs and tool lists.

Alec

### Touch 3 — one follow-up, then stop

Hello {{first_name}},

One follow-up, then I will leave it. If a security reviewer at {{company}} is asking which tools remain callable after untrusted text, the scope is the offer page above and the same mailto. If that review is not happening, ignore this.

Alec
