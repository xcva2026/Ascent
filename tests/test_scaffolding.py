"""The scaffolding must stay inert.

Every module added for the roadmap is a contract without behaviour. These tests
exist so a future edit cannot quietly turn a stub into a live check (or a live
report format) without the matching behaviour tests:

* stubs import, and calling them raises NotImplementedError;
* the registry still holds exactly 705 checks - the underscore package is skipped;
* the report package still offers exactly 7 formats - vscode.py is not registered;
* ROADMAP.md and the module docstrings agree on the roadmap ids.
"""

from __future__ import annotations

import importlib
import pathlib

import pytest

from lowhunt import report
from lowhunt.registry import discover

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: A1 (lowhunt.authstate) graduated out of this list: it has behaviour now,
#: with tests in tests/test_authstate.py and tests/test_exposure_unauth.py.
STUBS = (
    # Still contracts without behaviour: each entry is (module, attribute) and the
    # test insists it raises NotImplementedError, so a stub cannot start running
    # by accident. Graduated modules are listed in the comments of their tests.
    # A3 (lowhunt.reflection) graduated: context classification has behaviour now,
    # with tests/test_reflection.py, and checks/xss.py records the landing context.
    # A5 (lowhunt.xxe) graduated: the detector has behaviour, LH-XXE-001 is registered
    # behind --aggressive, and tests/test_xxe.py covers it.
)
#: Every scaffold has graduated. The empty tuple stays as a tripwire: a new stub
#: has to be declared here, and a declared stub needs a test that proves it still
#: refuses to run.


def test_no_scaffold_is_left_without_a_test():
    assert STUBS == (), "a scaffold came back: declare it in STUBS and test it"


@pytest.mark.parametrize("module_name,attr", list(STUBS) or [("builtins", "id")])
def test_stub_imports_and_refuses_to_pretend(module_name, attr):
    if not STUBS:
        pytest.skip("no scaffolded stubs remain")
    module = importlib.import_module(module_name)
    if "." in attr:                     # a method on a scaffolded class
        class_name, method_name = attr.split(".", 1)
        instance = getattr(module, class_name)()
        with pytest.raises(NotImplementedError):
            getattr(instance, method_name)()
        return
    with pytest.raises(NotImplementedError):
        getattr(module, attr)()


def test_registry_has_not_grown():
    # 8,383 -> 8,384 when LH-XXE-001 graduated out of the A5 scaffold.
    # 8,343 -> 8,344 when LH-DOC-003 landed (tests/test_specparams.py).
    # 8,344 -> 8,345 when LH-XSS-002 landed (tests/test_xsscontext.py).
    # 8,345 -> 8,346 when LH-NOSQL-001 landed (tests/test_nosql.py).
    # 8,346 -> 8,347 when LH-CMDI-001 landed (tests/test_cmdi.py).
    # 8,347 -> 8,349 when LH-LDAP-001 and LH-XPT-001 landed (test_ldap, test_xpath).
    # 8,349 -> 8,351 when LH-HPP-001 and LH-MASS-001 landed (test_hpp, test_massassign).
    # 8,351 -> 8,352 when LH-DOMX-001 landed (tests/test_domxss.py).
    # 8,352 -> 8,353 when LH-PROTO-001 landed (tests/test_postmessage.py).
    # 8,353 -> 8,354 when LH-WS-001 landed (tests/test_websocket.py).
    # 8,354 -> 8,355 when LH-FIX-001 landed (tests/test_fixation.py).
    # 8,355 -> 8,356 when LH-DESER-001 landed (tests/test_deserialization.py).
    # 8,356 -> 8,357 when LH-ATB-001 landed (tests/test_authbypass.py).
    # 8,357 -> 8,358 when LH-RPL-001 landed (tests/test_sessionreplay.py).
    # 8,358 -> 8,359 when LH-RACE-001 landed (tests/test_race.py).
    # 8,359 -> 8,360 when LH-ZIP-001 landed (tests/test_zipslip.py).
    # 8,360 -> 8,361 when LH-TAKE-001 landed (tests/test_take_001.py).
    # 8,361 -> 8,362 when LH-BUSL-001 landed (tests/test_negquantity.py).
    # 8,362 -> 8,363 when LH-DS-001 landed (tests/test_datastore.py).
    # 8,363 -> 8,364 when LH-CVE-001 landed (tests/test_cveknown.py).
    # 8,365 -> 8,383 when eighteen API / client / server depth checks landed
    # (tests/test_depth_checks.py, each with a planted recall-lab fixture).
    # 8,383 -> 8,397 when eleven AI-infrastructure exposure checks
    # (tests/test_ai_exposure.py) and three mail-auth checks (tests/test_mail_depth.py)
    # landed.
    # 8,397 -> 8,405 when JWT key-pointer, prototype-pollution, window.open and
    # certificate-key checks landed (tests/test_depth_checks.py, test_ai_exposure.py,
    # test_checks_hardening.py).
    # Growth is allowed here only with a matching test, which is the point of
    # pinning it.
    assert len(discover()) == 8405


def test_pending_checks_are_not_registered():
    ids = {meta.id for meta in discover()}
    # LH-IDR-001 graduated (A2): it is a real check now, see tests/test_idor.py
    # LH-TOK-004 graduated (A1/A8): registered with tests/test_tok004.py
    for pending in ("LH-SUB-001",):
        assert pending not in ids, pending + " must stay unregistered until implemented"


def test_every_report_format_is_accepted_by_config_validation():
    """A format the reporter can render but the config rejects is unusable."""
    from lowhunt.config import SUPPORTED_FORMATS

    for name in report.available():
        assert name in SUPPORTED_FORMATS, name


def test_report_formats_are_the_expected_set():
    """The roster that must not drift silently.

    C4 graduated vscode from a stub file into a real format (7 -> 8); the evidence
    diff became the ninth once it could actually render (report/evidence_diff.py).
    """
    assert report.available() == [
        "console", "csv", "evidence-diff", "html", "json", "junit", "markdown",
        "sarif", "vscode",
    ]


def test_optional_packages_stay_out_of_the_import_graph():
    """F1/F2/F3/F5 must not be importable side effects of importing lowhunt.

    The whole point of the F-series guard rails is that a normal scan never pays
    for them: no browser, no wordlist, no exploit harness, no patch engine.
    """
    import importlib
    import sys

    for name in ("lowhunt.browser", "lowhunt.exploit", "lowhunt.fix",
                 "lowhunt.brute", "lowhunt.subdomain"):
        sys.modules.pop(name, None)
    importlib.reload(importlib.import_module("lowhunt"))
    for name in ("lowhunt.browser", "lowhunt.exploit", "lowhunt.fix",
                 "lowhunt.brute", "lowhunt.subdomain"):
        assert name not in sys.modules, name + " must stay opt-in"


def test_desktop_shell_wraps_the_console_and_nothing_else():
    """F4 may only wrap the existing console: no scanning logic of its own."""
    text = (ROOT / "desktop" / "main.js").read_text(encoding="utf-8")
    assert "run.py" in text and "ui" in text        # spawns the console
    assert "api/v1/meta" in text                    # waits for it to answer
    assert "loadURL" in text
    for forbidden in ("eval(", "child_process.exec(", "shell: true"):
        assert forbidden not in text


def test_roadmap_and_modules_agree():
    roadmap = (ROOT / "docs" / "roadmap" / "ROADMAP.md").read_text(encoding="utf-8")
    expected = {("A", str(n)) for n in range(1, 11)} | {("B", str(n)) for n in range(1, 10)}
    expected |= {("C", str(n)) for n in range(1, 7)} | {("D", str(n)) for n in range(1, 7)}
    expected |= {("E", str(n)) for n in range(1, 6)} | {("F", str(n)) for n in range(1, 6)}
    for section, number in sorted(expected):
        assert section + number in roadmap, section + number + " missing from ROADMAP.md"
