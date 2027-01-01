"""Decision record: this is not a separate check (closed 2026-12-06).

The idea was LH-UNA-001 - "prove a catalogue row is readable without a session",
raising the 8,228 marker rows from "this path answers" to "anybody may read it".

It is already implemented where it belongs: checks/exposures.py::_prove_unauthenticated
issues an anonymous request whenever the scan has an auth block, and raises the row
to HIGH with severity_source=confirmed-anonymous only when authstate.compare says
unprotected. tests/test_exposure_unauth.py and test_exposure_unauth_e2e.py pin both
halves (escalates with a session, stays a fingerprint without one).

Why not a second check: two rules raising the same rows would double-report every
match, and the severity decision would live in two places. The remaining gap is not
a check but a proof - running that path against a real target that has a real
anonymous console (roadmap A6), which this machine cannot supply.

Kept as a file so the next session does not rebuild it from the idea.
"""
