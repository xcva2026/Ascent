"""Subdomain takeover fingerprints: a CNAME that points at a claimable service (A9).

The decision is offline once the CNAME is known: either the target suffix belongs
to a service where an unclaimed name can be registered, or it does not. DNS lives
in lowhunt.dnsq; this module only answers "is that suffix claimable, and by whom".

It is deliberately a list of suffixes and not a live service probe: a scanner that
starts claiming names to prove a point is no longer scanning.
"""

from __future__ import annotations

#: lowercase suffix -> service that lets anyone register the name
PROVIDERS = {
    "s3.amazonaws.com": "AWS S3",
    "s3-website": "AWS S3 website",
    "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.azure.com": "Azure VM",
    "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob",
    "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku DNS",
    "github.io": "GitHub Pages",
    "githubusercontent.com": "GitHub raw",
    "bitbucket.io": "Bitbucket Pages",
    "pages.dev": "Cloudflare Pages",
    "workers.dev": "Cloudflare Workers",
    "netlify.app": "Netlify",
    "vercel.app": "Vercel",
    "surge.sh": "Surge",
    "pantheonsite.io": "Pantheon",
    "readme.io": "ReadMe",
    "ghost.io": "Ghost",
    "myshopify.com": "Shopify",
    "unbouncepages.com": "Unbounce",
    "cargocollective.com": "Cargo",
    "statuspage.io": "Statuspage",
    "desk.com": "Desk",
    "zendesk.com": "Zendesk",
}


def normalise(name: str) -> str:
    return (name or "").strip().rstrip(".").lower()


def classify(cname: str) -> str:
    """The service a CNAME suffix belongs to, or "" when it is not claimable."""
    host = normalise(cname)
    if not host:
        return ""
    for suffix, service in PROVIDERS.items():
        if host == suffix or host.endswith("." + suffix):
            return service
    return ""


def fingerprint(host: str, cname: str):
    """(claimable, service, why) for one subdomain and its CNAME target."""
    if not normalise(cname):
        return False, "", "no CNAME: nothing to take over"
    service = classify(cname)
    if not service:
        return False, "", "%s points at %s, which is not a claimable service" % (
            normalise(host) or "the name", normalise(cname))
    return True, service, ("%s is a CNAME to %s (%s); an unclaimed name there can be "
                           "registered by anyone") % (normalise(host) or "the name",
                                                      normalise(cname), service)


__all__ = ["PROVIDERS", "classify", "fingerprint", "normalise"]
