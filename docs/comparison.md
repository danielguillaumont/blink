# How Blink compares

Blink is one design point among several, and none of them is complete on its own. The
commercial products are grouped by approach, not named.

| | Blink | Merry Maker (Target, open source) | Hosted crawler / synthetic scanners | In-page JavaScript agent | CSP-based platforms |
|---|---|---|---|---|---|
| Where it runs | Your host | Your host | Vendor cloud | Every customer's browser | Browser + vendor cloud |
| Sees real customers' sessions | Partly (CSP reports) | No | No | **Yes** | **Yes** (reports) |
| Blocks attacks | No (drafts and simulates CSP) | No | No | Some can | **Yes** (CSP enforcement) |
| Code in your checkout | None (reports need only a CSP header) | None | None | A script on the payment page | A header, sometimes a script |
| Traces card data leaving the page | **Yes** (canaries, decoded) | Known-bad destinations (IoC lists) | Varies | Some can | No |
| Checkout journeys | Yes, never submits | Yes, acts as a guest shopper | Usually | n/a | n/a |
| Script inventory + approvals (6.4.3) | Yes | No | Usually | Usually | Usually |
| Signed audit evidence (6.4.3 / 11.6.1) | **Yes** (signed report, ledger, bundles) | No (detection only) | Usually a report | Usually a report | Usually a report |
| YARA, IoCs, threat intel | Yes | Yes | Varies | Varies | Varies |
| Cost | Free, MIT | Free | Subscription | Subscription | Subscription |

## Where Blink is weaker

- An in-page agent sees what *every* customer gets. Blink sees what its own browsers get, so
  attacks that target a small share of real users can slip past.
- CSP-based products **prevent** as well as detect.
- Commercial products run fleets of vantage points and have threat-research teams behind
  them. Blink is a single host plus your own rules.

Choose Blink when you want self-hosted detection with signed evidence for PCI DSS 6.4.3 and
11.6.1 that verifies offline against a key you hold (whether it meets your assessment is your
QSA's call), and add a strict CSP as the preventive control. See also the
[threat model](threat-model.md) and the [PCI DSS mapping](pci-mapping.md).
