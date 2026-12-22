"""Tests for bola_checker.py. They start the demo API on a free local port."""

import json
import threading

import pytest
from werkzeug.serving import make_server

import bola_checker
import demo_api

ALICE = "alice-demo-token"
BOB = "bob-demo-token"
EMAIL = "alice@example.test"


@pytest.fixture(scope="module")
def target():
    server = make_server("127.0.0.1", 0, demo_api.app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield bola_checker.Target(f"http://127.0.0.1:{server.server_port}", delay=0)
    server.shutdown()


def check_one(target, path, private_text=EMAIL):
    checks = [{"name": "test", "path": path, "private_text": private_text}]
    return bola_checker.run_checks(target, checks, ALICE, BOB)[0]


@pytest.mark.parametrize(
    "path, expected",
    [
        ("/api/orders/101", bola_checker.VULNERABLE),
        ("/api/receipts/101", bola_checker.VULNERABLE),
        ("/api/invoices/101", bola_checker.PROTECTED),
        ("/api/addresses/101", bola_checker.REVIEW),
        ("/api/orders/999", bola_checker.ERROR),
    ],
)
def test_each_result(target, path, expected):
    assert check_one(target, path)["result"] == expected


def test_reason_separates_missing_login_from_bola(target):
    assert "without any login" in check_one(target, "/api/receipts/101")["reason"]
    assert "another logged-in user" in check_one(target, "/api/orders/101")["reason"]


def test_wrong_private_text_is_an_error_not_a_pass(target):
    row = check_one(target, "/api/orders/101", private_text="not in the response")
    assert row["result"] == bola_checker.ERROR


def test_two_working_accounts_are_accepted(target):
    bola_checker.confirm_accounts(target, "/api/me", ALICE, BOB)


def test_expired_token_stops_the_run(target):
    with pytest.raises(ValueError, match="OTHER_TOKEN was not accepted"):
        bola_checker.confirm_accounts(target, "/api/me", ALICE, "expired")


def test_same_account_twice_stops_the_run(target):
    with pytest.raises(ValueError, match="same profile"):
        bola_checker.confirm_accounts(target, "/api/me", ALICE, ALICE)


def test_example_config_loads():
    assert len(bola_checker.load_config("config.example.json")["checks"]) == 4


@pytest.mark.parametrize(
    "change, message",
    [
        ({"base_url": "127.0.0.1:5050"}, "base_url"),
        ({"profile_path": "api/me"}, "profile_path"),
        ({"checks": []}, "checks"),
        ({"checks": [{"name": "a", "path": "/x"}]}, "private_text"),
        ({"checks": [{"name": "a", "path": "x", "private_text": "secret"}]}, "path must start"),
        ({"checks": [{"name": "a", "path": "/x/101", "private_text": "101"}]}, "part of the path"),
    ],
)
def test_bad_config_is_rejected(tmp_path, change, message):
    config = {
        "base_url": "http://127.0.0.1:5050",
        "profile_path": "/api/me",
        "checks": [{"name": "a", "path": "/x", "private_text": "secret"}],
    }
    file = tmp_path / "config.json"
    file.write_text(json.dumps({**config, **change}))
    with pytest.raises(ValueError, match=message):
        bola_checker.load_config(file)


def test_report_has_results_but_no_tokens_or_private_data(target, tmp_path):
    file = tmp_path / "report.md"
    bola_checker.write_report([check_one(target, "/api/orders/101")], target.base_url, file)
    report = file.read_text()
    assert "| VULNERABLE | test | /api/orders/101 | 200 | 200 | 401 |" in report
    assert ALICE not in report and BOB not in report and EMAIL not in report


@pytest.mark.parametrize(
    "results, code",
    [
        (["PROTECTED", "REVIEW"], 0),
        (["PROTECTED", "ERROR"], 2),
        (["ERROR", "VULNERABLE"], 1),
    ],
)
def test_exit_code(results, code):
    assert bola_checker.exit_code([{"result": result} for result in results]) == code
