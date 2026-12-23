# Linkscope

A Manifest V3 browser extension that warns you about likely phishing pages. It combines its
own checks (lookalike domains, suspicious login forms, redirect chains) with three reputation
services, and explains every warning.

It is a portfolio project, not a replacement for your browser's built-in protection. Its
limits are measured and listed below.

![Warning on a suspicious page](docs/screenshot-banner.png)

## What it does

- Scores each page from 0 to 100 and shows the reasons in the popup.
- Warns on the page: a banner (Low), or an overlay (Suspicious, Dangerous).
- Shows a first verdict from the fast checks, then updates it if VirusTotal finds more.
- Checks a link from the right-click menu without opening it.
- Keeps a local history, link checks, CSV export and printable reports.
- Says "could not check" when a service fails, instead of reporting the page as safe.

| Popup | Dashboard |
|---|---|
| ![Popup](docs/screenshot-popup.png) | ![Dashboard](docs/screenshot-dashboard.png) |

## How scoring works

| Signal | Points |
|---|---|
| Google Safe Browsing match | 80 |
| IPQualityScore phishing, malware, or risk score above 75 | 60 |
| VirusTotal, 5 or more engines | 50 |
| Strong lookalike (`paypal.github.io`, `paypal-verify.com`, `paypa1.com`) | 40 |
| Weak lookalike (a brand name alone on its own domain, or close to a short name) | 10 |
| Mixed alphabets in the domain name | 40 |
| Login form that posts to another domain | 30 |
| Suspicious redirect chain | 25 |
| No HTTPS | 20 |
| Urgency language | 15 |
| Missing CSP or HSTS header | 5 each |

Safe is 0-20, Low 21-40, Suspicious 41-70, Dangerous above 70. The thresholds can be changed
in Settings. The weights are set by hand.

## Privacy

What may be sent to Google Safe Browsing, IPQualityScore and VirusTotal:

- The page address without its query string or fragment.
- Path parts that look like IDs or tokens are cut off (a best-effort rule).
- First-party pages of large brands (Gmail, Amazon, Facebook and others) are not sent.
- VirusTotal is only asked when the other checks already suspect the page, or both of the
  other services failed. Its submitted addresses may be visible to other VirusTotal users.

The services still learn which sites you visit and see your IP address. **Local checks only**
mode sends nothing. Whitelisted sites are never sent. History stays in your browser and
"Delete all scan data" removes it.

## Measured results

An offline test of the address-only checks (no services, no page content), 29 November 2026.
Phishing addresses came from Phishing.Database and the OpenPhish community feed, legitimate
domains from the Tranco top 1,000,000.

| | Result |
|---|---|
| Phishing with any warning (100,000 addresses) | 2.9% |
| Phishing with a full overlay | 0.8% |
| Legitimate domains flagged (1,000,000) | 543, about 0.5 per 1,000 |

**The local checks catch little on their own.** Most phishing domains contain no brand name,
so the reputation services do most of the work. Weighting lookalikes by strength of evidence
cut false flags from 2,270 to 543 while losing 47 of 2,933 phishing catches. Four brand-owned
domains were added to the brand list after this measurement. Method and caveats:
[docs/evaluation.md](docs/evaluation.md).

## Install

Needs Node.js (tested with 22).

```bash
git clone https://github.com/Yessineee/Linkscope.git
cd Linkscope
npm install
npm run build
```

Open `chrome://extensions` (or `brave://extensions`), turn on Developer mode, choose
**Load unpacked** and select `dist/`.

Add your own free API keys in Settings:
[Google Safe Browsing](https://console.cloud.google.com),
[IPQualityScore](https://www.ipqualityscore.com/create-account),
[VirusTotal](https://www.virustotal.com/gui/join-us). The free VirusTotal key is for
non-commercial use and allows 4 lookups per minute. Without keys, turn on Local checks only.

## Permissions

| Permission | Why |
|---|---|
| All sites | Check every page and show warnings on it |
| `tabs`, `webNavigation` | Know which page is loading and match results to the right tab |
| `webRequest` | Read response headers and follow redirects (observe only) |
| `storage` | Settings, keys, history and cache |
| `notifications`, `contextMenus` | Dangerous-site alerts and "Check this link" |
| `favicon` | Show site icons from the browser's own cache |

## Known limitations

- A hostile page can still remove or cover the warning, because it is drawn inside the page.
- Pages without a content script (such as the PDF viewer) get no on-page warning.
- The brand and multi-tenant host lists are written by hand and incomplete.
- A login form posting elsewhere only rates Low on its own. Forms added after load or inside
  frames are missed. Urgency detection is English only.
- A brand name spelled entirely in another alphabet is not detected.
- Pages on large brands' own domains are not looked up, so abuse hosted there can be missed.
- IPQualityScore scores vary between lookups, so borderline sites can change verdict.
- The redirect rule is untuned and may flag advertising click chains.
- API keys are stored unencrypted in the extension's local storage.
- The content script adds roughly 280 kB to each page, mostly the public suffix list.
- `npm audit` reports 5 known issues in build-time dependencies of `@crxjs/vite-plugin`; none
  are in the shipped extension (`npm audit --omit=dev` is clean).

The attacks considered and their status are in [docs/threat-model.md](docs/threat-model.md).

## Development

```bash
node --test      # unit tests
npm run lint
npm run build
```

The evaluation (`npm run eval`, `npm run eval:bands`) needs `top-1m.csv`, `openphish.txt` and
`phishing-database.txt` in `data/`, which is not committed. These lists contain live malicious
addresses: do not open them.

```
src/core/         URL parsing, brand rules, privacy rules (pure, tested)
src/background/   service worker, services, scoring
src/content/      form and text checks, warnings
src/popup/        toolbar popup
src/dashboard/    history and settings
scripts/eval/     offline evaluation
tests/
```

## License

MIT. Built by [Yessine Helal](https://github.com/Yessineee).