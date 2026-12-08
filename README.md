# Website Technology Detector — Tech Stack Lookup (BuiltWith Alternative)

<!-- demo-image -->
![Website Technology Detector (BuiltWith Alternative): input → output example](https://api.apify.com/v2/key-value-stores/db5dNNR6Lc3vERspz/records/website-technology-detector.png)

Find out which technologies a website runs on: CMS, e-commerce platform, analytics, JavaScript frameworks, web
server, CDN, payment and marketing tools, with versions where the site exposes them. A pay-per-site
**BuiltWith alternative** and **Wappalyzer alternative** for lead qualification, competitor research and security
inventories. It does not scrape builtwith.com or wappalyzer.com: it visits only the sites you list, once each.

## What does it do?
- Takes a list of domains or URLs and loads each page once over plain HTTP (robots.txt respected, polite rate limit).
- Matches the response (headers, cookie names, meta tags, HTML, script URLs, inline scripts, visible text) against
  more than 7,700 open-source technology fingerprints (enthec/webappanalyzer, the community Wappalyzer database).
- Resolves `implies`, `excludes` and `requires` rules, returns a confidence score per technology and a category map.
- Optional **Render JavaScript** mode opens the page in Chromium to also check JavaScript globals and DOM selectors
  (more detections, slower, more compute).
- Sites that block the request (403/429, anti-bot challenge) come back with `status: "blocked"` and are **not charged**.
  No proxies, no CAPTCHA bypass.

## Output data
One dataset item per site:

| Field | Description |
|---|---|
| `inputUrl`, `finalUrl`, `domain`, `statusCode` | Site as given, after redirects, host name, HTTP status |
| `technologies` | Array of `{name, slug, version, confidence, categories, website, cpe, saas, oss, evidence}` |
| `categories` | Map: category name → names of detected technologies |
| `technologyCount` | Number of technologies returned |
| `renderedJavaScript` | `true` when the browser mode was used |
| `status`, `errorMessage` | `ok`, `blocked` or `error`, with the reason |
| `scrapedAt` | ISO timestamp |

Only technology data about the site is stored. Page content and cookie values are never saved.

## Example
Input:
```json
{ "urls": ["https://www.python.org"], "maxItems": 3, "minConfidence": 50, "includeEvidence": false }
```
Output (shortened, real local run):
```json
{
  "inputUrl": "https://www.python.org",
  "domain": "www.python.org",
  "statusCode": 200,
  "technologies": [
    { "name": "jQuery", "slug": "jquery", "version": "1.8.2", "confidence": 100, "categories": ["JavaScript libraries"],
      "website": "https://jquery.com", "cpe": "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*", "saas": null, "oss": null, "evidence": null },
    { "name": "Nginx", "slug": "nginx", "version": null, "confidence": 100, "categories": ["Web servers", "Reverse proxies"],
      "website": "https://nginx.org/en", "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "saas": null, "oss": null, "evidence": null }
  ],
  "technologyCount": 7,
  "renderedJavaScript": false,
  "status": "ok"
}
```

## Pricing
Pay per event: **$2.00 per 1,000 websites analyzed** (event `site-analyzed`). Blocked and failed sites are free.
Typical compute cost is a few cents per 1,000 sites in HTTP mode; browser mode costs more.

## Use cases
- Lead generation: find all companies in a list that run Shopify, WooCommerce, HubSpot or a given CMS.
- Competitor and market research: which analytics, payment and marketing tools a market uses.
- Security inventory: outdated library or CMS versions across your own domains (CPE identifiers included).
- Agency prospecting and sales enrichment before outreach.
- AI agents: call the Actor as a tool to answer "what is this site built with?".

## FAQ
**Is this a BuiltWith / Wappalyzer scraper?** No. It uses the open-source fingerprint database and analyzes the sites you give it.

**Why are fewer technologies found than in a browser extension?** HTTP mode cannot run JavaScript. Enable *Render JavaScript* for JS globals and DOM checks.

**What if a site blocks the request?** It is reported as `blocked` and not charged. The Actor does not bypass anti-bot systems or login walls.

**Does it respect robots.txt?** Yes. Sites that disallow the page are returned with `status: "error"`.

**Does it collect personal data?** No. Only technology information about websites.

## License and source code
GPL-3.0-or-later. Technology fingerprints come from [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer)
(GPL-3.0, continuation of Wappalyzer), pinned commit `9948b9c`, unmodified; see `NOTICE.md`.
Source code: https://github.com/dobrebogdan19/website-technology-detector
