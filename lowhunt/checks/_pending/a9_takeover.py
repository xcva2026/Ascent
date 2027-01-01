"""Dangling CNAME points at a claimable service (A9) - designed, not implemented.

Intended id:   LH-SUB-001
Intended sev:  MEDIUM
Depends on:    lowhunt.a9-feature (see docs/roadmap/ROADMAP.md)
Note:          CNAME chain ends in a known takeover fingerprint. Needs lowhunt.takeover.

Why this file exists: discover() skips underscore packages, so writing the
design here costs nothing at runtime. Move the file up one level and add
@register plus a meta block only when the behaviour tests exist.
"""

CHECK_ID = "LH-SUB-001"
ROADMAP_ID = "A9"
