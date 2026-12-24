"""Subdomain-takeover service fingerprints, ported from hakluke's quickrecon HOSTFP table.

Only the services quickrecon flags as takeover-prone (the fourth ``true`` element in each HOSTFP.js
row) are kept. A dangling CNAME to one of these is a takeover candidate: the per-tenant hostname
(the part in front of the service domain) is not registered — or has been released — so an attacker
who claims it can serve content on the victim's subdomain.

The patterns are kept purely as data (regex source string + service name) so nothing here reaches
the network and the list is easy to audit against the upstream table. The regexes are the literal
HOSTFP.js sources: they are end-anchored (``$``) and matched case-insensitively, exactly as the
browser tool does with ``RegExp.test``.
"""

import re

# (regex source, service name) pairs, in the order quickrecon lists them. Only the rows whose
# fourth element is ``true`` in HOSTFP.js are included here.
PATTERNS = [
    (r"s3[.-][a-z0-9-]*\.amazonaws\.com$|\.s3\.amazonaws\.com$", "Amazon S3"),
    (r"\.azureedge\.net$|\.azurefd\.net$", "Azure CDN"),
    (r"\.cloudapp\.(?:net|azure\.com)$|\.azurewebsites\.net$", "Microsoft Azure"),
    (r"\.trafficmanager\.net$", "Azure Traffic Manager"),
    (r"\.blob\.core\.windows\.net$", "Azure Blob Storage"),
    (r"\.storage\.googleapis\.com$", "Google Cloud Storage"),
    (r"\.firebaseapp\.com$|\.web\.app$", "Firebase Hosting"),
    (r"\.github\.io$", "GitHub Pages"),
    (r"\.gitlab\.io$", "GitLab Pages"),
    (r"\.netlify\.app$|\.netlify\.com$", "Netlify"),
    (r"\.vercel-dns\.com$|\.vercel\.app$", "Vercel"),
    (r"\.herokudns\.com$|\.herokuapp\.com$", "Heroku"),
    (r"\.herokussl\.com$", "Heroku SSL"),
    (r"\.pantheonsite\.io$", "Pantheon"),
    (r"\.wpengine\.com$", "WP Engine"),
    (r"\.myshopify\.com$|shops\.myshopify", "Shopify"),
    (r"\.bigcommerce\.com$", "BigCommerce"),
    (r"\.squarespace\.com$|\.sqspdns\.com$", "Squarespace"),
    (r"\.wixdns\.net$|\.wix\.com$", "Wix"),
    (r"\.webflow\.io$", "Webflow"),
    (r"\.ghost\.io$", "Ghost"),
    (r"\.hubspot(?:\.net)?$|\.hs-sites\.com$", "HubSpot"),
    (r"\.zendesk\.com$", "Zendesk"),
    (r"\.freshdesk\.com$", "Freshdesk"),
    (r"\.intercom\.help$|\.custom\.intercom\.help$", "Intercom"),
    (r"\.helpscoutdocs\.com$", "Help Scout"),
    (r"\.statuspage\.io$", "Statuspage"),
    (r"\.readthedocs\.io$", "Read the Docs"),
    (r"\.gitbook\.io$", "GitBook"),
    (r"\.unbouncepages\.com$", "Unbounce"),
    (r"\.pardot\.com$", "Pardot"),
    (r"\.mktoweb\.com$|\.marketo\.com$", "Marketo"),
    (r"\.desk\.com$", "Desk.com"),
    (r"\.surge\.sh$", "Surge"),
    (r"\.bitbucket\.io$", "Bitbucket Pages"),
]

_COMPILED = [(re.compile(src, re.IGNORECASE), name) for src, name in PATTERNS]


def match(target: str):
    """Return the takeover-prone service whose pattern matches ``target``, or None.

    The target is a CNAME value (a hostname, possibly with a trailing dot). Matching is
    case-insensitive and unanchored at the start, mirroring quickrecon's ``RegExp.test``.
    """
    target = target.strip().rstrip(".").lower()
    for regex, name in _COMPILED:
        if regex.search(target):
            return name
    return None
