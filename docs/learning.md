# Learned baselines

Real checkouts rotate values on every load: CSRF tokens, render ids, timestamps, promo banners,
cache-busters and script nonces. Without rules for them, every scan reports a change. Writing
those rules by hand means writing CSS selectors for things you didn't build. `blink baseline
--learn` writes them for you.

```bash
blink baseline --learn            # 3 captures (the default), back to back
blink baseline --learn 5 --learn-interval 2m   # 5 captures, two minutes apart
```

Blink captures each target and profile N times (2–20). Anything that **differs between those
captures** becomes a learned volatility rule. The last capture becomes the baseline. The rules go
to `blink.learned.yaml` next to `blink.yaml`. Review that file and commit it.

## What is learned

| Difference between captures | Learned as | Effect |
|---|---|---|
| An attribute value on the same element (a CSRF token, `data-render-id`) | `normalize.volatile_attributes` | the value is replaced by `[volatile]` before the DOM is compared |
| Text inside the same element (a timestamp, a rotating promo) | `normalize.volatile_text` | the text is replaced by `[volatile]` |
| A query value in an `src`/`href` with the same origin and path (a cache-buster) | `normalize.volatile_query` | only that query value is masked; a change of host or path still counts |
| A script or request URL with the same origin and path whose query values change | `query_params` | the query value is masked before the scripts and network detectors compare |
| An inline script that differs only in token-like substrings (nonces, build ids) | `inline_scripts` | every variant gets one stable identity, so the inventory sees one script |
| Pixels of the payment-region screenshot (a connected changed area) | `visual_masks` | the area is painted over in both screenshots before the visual diff |

Learned rules are merged with the `normalize:` rules you wrote in `blink.yaml`. They only ever
add masking.

## The guardrail: values, never structure

Learning can mask a **value**. It never learns **structure**. When something is present in some
captures and not others, it is reported as a structural difference and left visible to every
detector:

- an element, script, iframe, form or form field that appears or disappears;
- an attribute that appears or disappears;
- a change to a script or frame URL, a form `action`, `integrity`, `name`, `id`, `class`,
  `type` or `autocomplete`;
- a URL attribute that points to another origin or path;
- a URL or destination seen in only some captures;
- an inline script whose body changes beyond tokens, or whose count changes;
- a visual change covering more than 25% of the payment region.

`blink baseline --learn` prints these as `not learned (structure): ...`. Check them before you
approve the inventory, because one may be a change that happened while you were learning.

!!! warning "If the page is already compromised"
    Learning can't tell an attacker's script from yours when it's present in every capture.
    That's true of any baseline. The inventory is the control: a script in the baseline still
    raises `inventory.unapproved` on every scan until someone approves it with a justification.
    A test proves this for a script injected during learning.

## The file

```yaml
# Learned by `blink baseline --learn`: values that differed between baseline captures.
# Review and commit this file. Learning masks values only, never structure.
version: 1
targets:
  checkout:
    learned_at: '2026-11-29T05:22:39Z'
    captures: 3
    profiles: [desktop-chrome, mobile-safari-ish]
    normalize:
      volatile_attributes:
      - selector: form[id="checkout-form"] > input[name="csrf_token"]
        attributes: [value]
      volatile_text:
      - html > body > header.site-header > span.timestamp
      volatile_query: []
    query_params: []
    inline_scripts: []
    visual_masks: []
    structural: []      # differences that were not learned
```

Selectors are anchored at the nearest ancestor with an `id`. You can edit or delete rules. A new
`blink baseline --learn` for a target replaces that target's rules and leaves other targets
alone. Learning always captures with the rules in `blink.yaml` only, so it sees every volatile
value again. To stop using learned rules, delete the file. Set `learned:` in `blink.yaml` to keep
the file somewhere else.

Each learning run is recorded in the ledger as `baseline.learned`, with the snapshot ids of
every capture, and the [audit report](report.md) lists the learned rules per target.

## Tips

- Space the captures out (`--learn-interval`) when values rotate slowly, for example a banner that
  changes every few minutes.
- On the lab, a bare target with no `masks` and no `normalize` rules is noisy. After `--learn 3`,
  the clean and noise-only scenarios produce zero findings, and every tamper scenario is still
  detected. The test suite runs exactly this check.
