"""Checks that are designed but not implemented yet.

registry.discover() skips every module and package whose name starts with an
underscore, so nothing in here is imported or registered. When a check is ready
it moves up one level, gains @register and a meta block, and brings its tests
with it. Keeping the slot here means the design is written down instead of
living in a chat log.

Graduation rule: a module leaves this package only in the same step that adds its
behaviour tests and its lab defect - never earlier.

What is left, and why each is still here:

* a9_takeover.py - the fingerprint logic exists (lowhunt.takeover), but proving
  it end to end needs a real dangling CNAME, which this machine cannot create.
  Registering LH-SUB-001 without that proof would put an unproven rule in front
  of real targets.
* unauth.py - a candidate (LH-UNA-001) that would raise catalogue rows from
  "answers" to "answers anonymously". authstate.compare already answers that for
  the handwritten rows; the catalogue-wide version changes severity policy and
  needs its own design pass.

Graduated so far: a5_xxe -> LH-XXE-001, a6_cache_poison -> LH-CAC-007,
a8_jwt_deep -> LH-TOK-004. Their modules and tests live one level up.
"""
