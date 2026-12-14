**Website Technology Detector** finds the tech stack of any website: CMS, e-commerce platform, analytics, JavaScript
frameworks, web server, CDN, payment and marketing tools, with versions where the site exposes them. A pay-per-site
technology detector and **BuiltWith alternative** (and **Wappalyzer** alternative) for lead qualification, competitor
research and security inventories. It does not scrape builtwith.com or wappalyzer.com: it visits only the sites you
list, once each.

<!-- demo-image -->
![Website Technology Detector (BuiltWith Alternative): input → output example](https://api.apify.com/v2/key-value-stores/db5dNNR6Lc3vERspz/records/website-technology-detector.png)

## What does the technology detector do?
- Takes a list of domains or URLs and loads each page once over plain HTTP (robots.txt respected, polite rate limit).
- Matches the response (headers, cookie names, meta tags, HTML, script URLs, inline scripts, visible text) against
  more than 7,700 open-source technology fingerprints (enthec/webappanalyzer, the community Wappalyzer database).
- Resolves `implies`, `excludes` and `requires` rules, returns a confidence score per technology and a category map.
- Optional **Render JavaScript** mode opens the page in Chromium to also check JavaScript globals and DOM selectors
  (more detections, slower, more compute).
- Sites that block the request (403/429, anti-bot challenge) come back with `status: "blocked"` and are **not charged**.
  No proxies, no CAPTCHA bypass.
- Every result says whether it can be trusted (`quality`): a redirect to a different site, a URL that is not a web
  page, a JavaScript-only page read without rendering, or a page too large to check fully is a `warning`; blocked
  sites, errors and sites where nothing at all was detected are `failed` and not charged.

## How to find the tech stack of a website
1. Open the Actor in Apify Console and paste the domains or URLs into **Websites**.
2. Set **Max websites** to cap the cost of the run.
3. Optional: switch on **Render JavaScript** for more detections on JavaScript-heavy sites, and raise
   **Minimum confidence** to keep only sure matches.
4. Click **Start**; each website becomes one item with its technologies and categories.
5. Export the results as JSON, CSV or Excel, or read them through the API.

## Output data
One dataset item per site:

| Field | Description |
|---|---|
| `inputUrl`, `finalUrl`, `domain`, `statusCode` | Site as given, after redirects, host name, HTTP status |
| `technologies` | Array of `{name, slug, version, confidence, categories, website, cpe, saas, oss, evidence}` |
| `categories` | Map: category name → names of detected technologies |
| `technologyCount` | Number of technologies returned |
| `belowMinConfidence` | Detections left out by your `minConfidence` setting (0 = nothing hidden) |
| `renderedJavaScript` | `true` when the browser mode was used |
| `status`, `errorMessage` | `ok`, `blocked` or `error`, with the reason |
| `quality`, `qualityReasons` | `ok`, `warning` or `failed`, and why (e.g. `redirected to another site (example.net)`) |
| `scrapedAt` | ISO timestamp |

Only technology data about the site is stored. Page content and cookie values are never saved.

## Input example
Input in JSON:
```json
{ "urls": ["https://www.python.org"], "maxItems": 3, "minConfidence": 50, "includeEvidence": false }
```
### Output example
Output in JSON (shortened, real local run):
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
  "belowMinConfidence": 0,
  "renderedJavaScript": false,
  "status": "ok"
}
```

## Pricing
Pay per event: **$2.00 per 1,000 websites analyzed** (event `site-analyzed`) on the Free plan, with Store discounts
on paid Apify plans: Bronze $1.80, Silver $1.60, Gold $1.40 per 1,000 websites.

Calculated example: a lead list of 5,000 domains where 300 block the request = 4,700 sites × $0.002 = **$9.40** on
the Free plan (4,700 × $0.0014 = $6.58 on Gold). Blocked and failed sites are free, including sites where no
technology at all could be detected (`quality: "failed"`).
Typical compute cost is a few cents per 1,000 sites in HTTP mode; browser mode costs more.

## Use cases
- Lead generation: find all companies in a list that run Shopify, WooCommerce, HubSpot or a given CMS.
- Competitor and market research: which analytics, payment and marketing tools a market uses.
- Security inventory: outdated library or CMS versions across your own domains (CPE identifiers included).
- Agency prospecting and sales enrichment before outreach.
- AI agents: call the Actor as a tool to answer "what is this site built with?".

## Use with AI agents (MCP)
The Actor runs with limited permissions, so AI agents can call it through the Apify MCP server
(`https://mcp.apify.com`): search for "technology detector", then call it with `{"urls": ["https://example.com"]}`
and read the tech stack from the dataset. Fields not given use their defaults.

## Related Actors
Other Actors by the same developer:

- [PDF to Text & Image OCR](https://apify.com/dobrr19/pdf-image-to-text-ocr) — convert PDFs and images to text and Markdown with tables.
- [Merge Datasets & Remove Duplicates](https://apify.com/dobrr19/dataset-merge-dedup-transform) — merge datasets and CSV/JSON files and remove duplicates, e.g. to combine several tech stack lookups.

## FAQ
**Does the Actor send anything elsewhere?** Only anonymous counts at the end of a run: how many results were ok, warning or failed and generic reasons (for example "only N characters on the page"), so we notice when quality drops. Never your inputs, files, URLs or results.

**Is this a BuiltWith alternative or a BuiltWith / Wappalyzer scraper?** It is an alternative, not a scraper. It uses the open-source fingerprint database and analyzes the sites you give it.

**Why are fewer technologies found than in a browser extension?** HTTP mode cannot run JavaScript. Enable *Render JavaScript* for JS globals and DOM checks.

**How do I find results that may be incomplete?** Filter on `quality` = `warning` and read `qualityReasons`; the run's status message also counts them.

**What happens if a site blocks the request?** It is reported as `blocked` and not charged. The Actor does not bypass anti-bot systems or login walls.

**Does it respect robots.txt?** Yes. Sites that disallow the page are returned with `status: "error"`.

**Does it collect personal data?** No. Only technology information about websites.

## License and source code
GPL-3.0-or-later. Technology fingerprints come from [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer)
(GPL-3.0, continuation of Wappalyzer), pinned commit `9948b9c`, unmodified; see `NOTICE.md`.
Source code: https://github.com/dobrebogdan19/website-technology-detector
