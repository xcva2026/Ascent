"""Named-account governance for the MCP server.

An agent passes an account *name*; the password lives in the server's
environment, the account is pinned to hosts, and nothing returned to the agent
ever contains the secret.
"""

from __future__ import annotations

import pytest

from lowhunt.mcpserver import account_auth, parse_accounts, parse_rails


def write_accounts(tmp_path, body: str):
    path = tmp_path / "accounts.yaml"
    path.write_text(body, encoding="utf-8")
    return str(path)


GOOD = """
accounts:
  - name: alice
    username: alice
    password_env: ALICE_PASSWORD
    hosts: [app.staging.example.com]
    login_url: /login
    success_marker: Signed in
  - name: bob
    username: bob@example.test
    password: hunter2
    hosts:
      - "*.staging.example.com"
"""


def test_parse_accounts_loads_names_and_hosts(tmp_path):
    accounts = parse_accounts(write_accounts(tmp_path, GOOD))
    assert [a.name for a in accounts] == ["alice", "bob"]
    assert accounts[0].password_env == "ALICE_PASSWORD"
    assert accounts[0].hosts == ("app.staging.example.com",)
    assert accounts[1].hosts == ("*.staging.example.com",)


def test_parse_accounts_rejects_bad_entries(tmp_path):
    with pytest.raises(ValueError, match="accounts:"):
        parse_accounts(write_accounts(tmp_path, "targets: []\n"))
    with pytest.raises(ValueError, match="duplicate account"):
        parse_accounts(write_accounts(tmp_path, """
accounts:
  - {name: a, username: u, password: p, hosts: [h]}
  - {name: a, username: u, password: p, hosts: [h]}
"""))
    with pytest.raises(ValueError, match="hosts is required"):
        parse_accounts(write_accounts(tmp_path, """
accounts:
  - {name: a, username: u, password: p}
"""))
    with pytest.raises(ValueError, match="password_env"):
        parse_accounts(write_accounts(tmp_path, """
accounts:
  - {name: a, username: u, hosts: [h]}
"""))


def test_account_host_binding_is_exact_or_glob():
    accounts = parse_accounts("")  # empty path -> no accounts, still valid
    assert accounts == ()
    from lowhunt.mcpserver import Account

    alice = Account(name="alice", username="alice", hosts=("app.example.com",))
    assert alice.host_matches("app.example.com")
    assert alice.host_matches("APP.EXAMPLE.COM.")
    assert not alice.host_matches("other.example.com")
    globbed = Account(name="bob", username="bob", hosts=("*.example.com",))
    assert globbed.host_matches("a.example.com")
    assert not globbed.host_matches("example.com")


def test_rails_load_accounts_from_file(tmp_path):
    rails = parse_rails(accounts_file=write_accounts(tmp_path, GOOD))
    assert [a.name for a in rails.accounts] == ["alice", "bob"]


def test_account_auth_refuses_unknown_host_and_missing_env(tmp_path, monkeypatch):
    rails = parse_rails(accounts_file=write_accounts(tmp_path, GOOD))
    monkeypatch.delenv("ALICE_PASSWORD", raising=False)

    auth, error = account_auth(rails, "nobody", "app.staging.example.com", "https://x/")
    assert auth is None and "unknown account" in error["error"]

    auth, error = account_auth(rails, "alice", "evil.example.com", "https://evil.example.com/")
    assert auth is None and "not allowed" in error["error"]
    assert error["hosts"] == ["app.staging.example.com"]

    auth, error = account_auth(rails, "alice", "app.staging.example.com",
                               "https://app.staging.example.com/")
    assert auth is None and "ALICE_PASSWORD" in error["error"]

    monkeypatch.setenv("ALICE_PASSWORD", "s3cret")
    auth, error = account_auth(rails, "alice", "app.staging.example.com",
                               "https://app.staging.example.com/")
    assert error is None
    assert auth["login_url"] == "https://app.staging.example.com/login"
    assert auth["username"] == "alice"
    assert auth["password"] == "s3cret"
    assert auth["success_marker"] == "Signed in"
    # The dataclass repr must not leak the secret either.
    assert "s3cret" not in repr(rails.accounts[0])


def test_account_with_plain_password_still_works(tmp_path, monkeypatch):
    rails = parse_rails(accounts_file=write_accounts(tmp_path, GOOD))
    auth, error = account_auth(rails, "bob", "api.staging.example.com",
                               "https://api.staging.example.com/")
    assert error is None
    assert auth["password"] == "hunter2"
    assert auth["login_url"] == "https://api.staging.example.com/login"
    assert "hunter2" not in repr(rails.accounts[1])
