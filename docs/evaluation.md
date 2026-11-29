# Local detection: offline evaluation

Measured on 2026-11-11 with `npm run eval`. This covers only the checks that work without
any outside service: the lookalike and impersonation rules on the address, plus the plain-HTTP
signal. The three lookup APIs and the page-content signals are not part of it.

## Data

- Phishing addresses: Phishing.Database active links (MIT license) and the OpenPhish community
  feed (non-commercial use only). The OpenPhish feed gave only 300 addresses, so results are
  effectively Phishing.Database results. Sample: 5,000 addresses, at most 3 per domain.
- Legitimate domains: the Tranco list, as `https://domain/`. Two groups: the top 1,000, and
  5,000 random domains ranked below 10,000.
- The data is not committed. Addresses were only parsed as text, never visited.

## Results (two samples)

| | Seed 42 | Seed 7 |
|---|---|---|
| Phishing caught, any warning | 2.8% | 2.8% |
| Phishing caught, overlay | 0.7% | 0.7% |
| False alarms per 1,000, top 1,000 sites | 23.0 | 23.0 (same set) |
| False alarms per 1,000, long tail | 2.8 | 1.8 |

About 74% of missed phishing addresses were ordinary domains and 24% were on shared hosting.

## What this means

- Address-only local checks catch a small share of phishing. Most phishing domains contain
  no brand name, so the lookup services and the blocklists behind them do almost all the work.
- The top-sites false alarms are mostly other domains owned by the same brands
  (`facebook.net`, `adobe.io`, `google.com.hk`) and infrastructure domains that people do not
  type into a browser.
- The long-tail rate is an upper bound: Tranco membership is not proof of legitimacy.

## Limits

- Legitimate addresses were root domains over HTTPS, so path-based rules cannot be evaluated.
- The phishing list is automatically assembled and may include stale or mislabeled entries.
- Two samples are small; the long-tail counts (14 and 9) are within sampling noise.


## Whole Tranco list (1,000,000 domains), 2026-11-13

2,270 domains flagged (2.27 per 1,000). Flags by kind: typosquat 1,109, wrong-domain 1,096,
combosquat 65.

| Rank band | Domains | Flagged | Per 1,000 |
|---|---|---|---|
| 1-1,000 | 1,000 | 23 | 23.0 |
| 1,001-10,000 | 9,000 | 148 | 16.4 |
| 10,001-50,000 | 40,000 | 283 | 7.1 |
| 50,001-100,000 | 50,000 | 151 | 3.0 |
| 100,001-1,000,000 | 900,000 | 1,665 | 1.85 |

Exempting popular domains would not reach a budget of 1 false banner per 1,000: even with the
top 100,000 exempt, 1.85 per 1,000 remain below the cutoff, and only 27% of all flags would go.
The flags are concentrated: 15 brands account for 48% of them. The most common cause of
wrong-domain flags appears to be country sites of global brands (for example `sony.dk`,
`microsoft.co.il`), which the current country list does not cover.


## Per rule (100,000 phishing addresses, 1,000,000 legitimate domains), 2026-11-29

| Rule | Phishing caught | Legitimate flagged | Rate ratio |
|---|---|---|---|
| Brand in a subdomain | 1,448 | 0 (not measurable) | n/a |
| Combosquat | 773 | 65 | about 119 |
| Typosquat | 686 | 1,109 | about 6 |
| Wrong domain | 26 | 1,096 | about 0.24 |

- Wrong-domain fires less often on phishing than on legitimate domains, mostly on a brand's own
  country and product sites (sony.dk, adobe.io, google.com.hk).
- Typosquat noise is concentrated on short brand names (icloud, gmail, asana, zelle, figma, slack,
  notion, apple, openai, vimeo, spacex); phishing catches concentrate on longer names (telegram,
  whatsapp, facebook, discord, instagram).
- Telegram alone is 59% of typosquat catches, so the phishing sample is dominated by a few
  campaigns; per-brand conclusions from it do not generalize.
- The legitimate set contains no subdomains, so the brand-in-subdomain rule's false-alarm rate is
  not measured.


## After weighting lookalikes by evidence strength, 2026-11-29

Weak evidence (a brand name alone on a separate registered domain; a typosquat of a brand name
shorter than 7 letters that is not a pure look-alike swap) is worth 10 points instead of 40.

| | Before | After |
|---|---|---|
| Legitimate domains flagged (of 1,000,000) | 2,270 | 543 |
| Flagged per 1,000, rank 100,001-1,000,000 | 1.85 | 0.52 |
| Flagged per 1,000, top 1,000 | 23.0 | 5.0 |
| Phishing with any warning (of 100,000) | 2,933 | 2,886 |
| Phishing with the overlay | 0.8% | 0.8% |

The weight is set by hand; the measurements justify the direction, not the exact numbers.