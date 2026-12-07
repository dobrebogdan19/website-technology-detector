# Golden data — Website Technology Detector (D30)

Real responses from well-known public sites, captured on 2026-12-07 by `capture.py` (run by the `golden-capture`
workflow; robots.txt checked, one request per site). Each snapshot keeps the status, response headers, cookie
**names** (values dropped) and the HTML with the visible text removed (tags, attributes, scripts and meta kept:
that is what fingerprints match).

`sites.json` holds the expected result, written from what is publicly known about each site — not copied from the
detector's output:

| Site | Must detect | Must not detect | Why we know |
|---|---|---|---|
| wordpress.org | WordPress, Nginx, PHP | Shopify, Drupal, Next.js, Wix | WordPress project site, served by nginx (`server` header) |
| nextjs.org | Next.js, React, Vercel | WordPress, Shopify, Drupal, jQuery | Next.js project site, hosted on Vercel (`x-vercel-*` headers) |
| allbirds.com | Shopify, Cloudflare | WordPress, Drupal, Magento, WooCommerce | Well-known Shopify Plus store behind Cloudflare |
| python.org | jQuery, Nginx, Varnish | WordPress, Shopify, Drupal, Next.js | Django site served via nginx + Fastly/Varnish, jQuery in page source |
| apify.com | Next.js, React | WordPress, Shopify, Drupal, Wix | Loads `/_next/static/` chunks |
| drupal.org | — (bot challenge) | — | Fastly challenge page: the Actor must report it as blocked, not as a result |

The first capture found two real bugs: Next.js was missed on App-Router sites (no `__NEXT_DATA__`) and the Fastly
challenge was not recognized as blocked. Both are fixed (`fingerprints.SUPPLEMENT`, `detect.BLOCK_MARKERS`).

Re-capture when a site changes (and re-check the table by hand):
`gh workflow run golden-capture.yml -f actor=website-technology-detector`, then `git fetch origin golden/website-technology-detector`.
