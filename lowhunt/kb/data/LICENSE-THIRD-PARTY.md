# Third-party data shipped with lowhunt

Every file under `lowhunt/kb/data` is generated from one of the sources below.
`MANIFEST.json` records which file came from which source, plus its sha256.

| Source | Licence | Used for | Obligation |
|---|---|---|---|
| projectdiscovery/nuclei-templates | MIT | tech fingerprints, CVE metadata, default logins | copyright notice |
| EnableSecurity/wafw00f | BSD-3-Clause | WAF fingerprints | copyright notice |
| assetnote/wordlists | Apache-2.0 | directory and subdomain wordlists | notice |
| swisskyrepo/PayloadsAllTheThings | MIT | injection payload corpus | copyright notice |
| CISA KEV | public domain (US Government work) | known-exploited list | attribution |
| lowhunt itself | MIT | DBMS error signatures, takeover suffixes, baseline payloads | - |

## What is deliberately absent

These projects were consulted to check coverage and are **not** copied, because
their licences (GPLv2 / AGPLv3 / GPL-3.0) are incompatible with shipping this
data under MIT:

* sqlmapproject/sqlmap - error signature coverage only
* s0md3v/Arjun - parameter-name coverage only
* maurosoria/dirsearch - directory coverage only
* cr0hn/dnsrecon - subdomain coverage only
* enthec/webappanalyzer - technology coverage only

## What is extracted from nuclei templates

Metadata only: the CVE id, CPE (vendor, product, version), CVSS score, EPSS
score, CWE id, the `verified` flag, the template path, and for technology
fingerprints the literal matcher words. The detection logic itself is written in
Python inside lowhunt, so every finding can be traced to code a reader can audit.

## Reproducing

    python tools/fetch_kb.py --refresh

That re-downloads every source into `.cache/kb/`, regenerates `lowhunt/kb/data`,
and rewrites `MANIFEST.json`. `python tools/fetch_kb.py` without `--refresh` uses
the cache, so a checkout with a populated cache works offline.
