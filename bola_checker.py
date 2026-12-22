"""
BOLA checker

Checks an API for Broken Object Level Authorization (BOLA), also called IDOR.

For each path in the config file, the same GET request is sent three times:
  1. as the owner of the object
  2. as a different user
  3. with no login

If text that only the owner should see comes back in request 2 or 3, the
endpoint is reported as VULNERABLE.

Use it only on systems you own or have written permission to test.
"""

import argparse
import json
import os
import sys
import time

import requests

VULNERABLE = "VULNERABLE"
PROTECTED = "PROTECTED"
REVIEW = "REVIEW"
ERROR = "ERROR"

# Status codes an API normally uses to refuse access to someone else's object.
BLOCKED_CODES = (401, 403, 404)


class Target:
    """The API being tested: its address, extra headers and request delay."""

    def __init__(self, base_url, extra_headers=None, delay=0.5):
        self.base_url = base_url.rstrip("/")
        self.extra_headers = extra_headers or {}
        self.delay = delay

    def get(self, path, token=None):
        """Send one GET request, with a bearer token if one is given.

        Redirects are not followed, so a token is never sent to another host.
        """
        time.sleep(self.delay)
        headers = dict(self.extra_headers)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return requests.get(
            self.base_url + path, headers=headers, timeout=10, allow_redirects=False
        )


def load_config(path):
    """Read the JSON config file and stop early if something is wrong with it."""
    with open(path, encoding="utf-8") as file:
        config = json.load(file)

    if not config.get("base_url", "").startswith(("http://", "https://")):
        raise ValueError("base_url must start with http:// or https://")
    if not config.get("profile_path", "").startswith("/"):
        raise ValueError("profile_path must start with /")
    if not config.get("checks"):
        raise ValueError("checks needs at least one entry")

    for check in config["checks"]:
        for field in ("name", "path", "private_text"):
            if not isinstance(check.get(field), str) or not check[field]:
                raise ValueError(f"every check needs {field} as text: {check}")
        if not check["path"].startswith("/"):
            raise ValueError(f"path must start with /: {check['path']}")
        # Otherwise an error like "order 101 not found" would look like a leak.
        if check["private_text"] in check["path"]:
            raise ValueError(f"private_text must not be part of the path: {check['path']}")
    return config


def confirm_accounts(target, profile_path, owner_token, other_token):
    """Make sure both tokens work and belong to two different accounts.

    Without this step, an expired second token would make every endpoint
    look PROTECTED.
    """
    owner = target.get(profile_path, owner_token)
    other = target.get(profile_path, other_token)

    for name, response in (("OWNER_TOKEN", owner), ("OTHER_TOKEN", other)):
        if response.status_code != 200:
            raise ValueError(
                f"{name} was not accepted by {profile_path} (HTTP {response.status_code})"
            )
    if owner.text == other.text:
        raise ValueError("both tokens returned the same profile, use two different accounts")


def decide(private_text, owner, other, no_login):
    """Compare the three responses and return (result, reason)."""
    if owner.status_code != 200 or private_text not in owner.text:
        return ERROR, "the owner did not get private_text back, check the path"
    if private_text in no_login.text:
        return VULNERABLE, "the data is returned without any login"
    if private_text in other.text:
        return VULNERABLE, "another logged-in user can read the owner's data"
    if other.status_code in BLOCKED_CODES and no_login.status_code in BLOCKED_CODES:
        return PROTECTED, "only the owner can read it"
    return REVIEW, "nothing leaked, but a status code is unusual, check by hand"


def run_checks(target, checks, owner_token, other_token):
    """Run every check and return a list of result dictionaries."""
    results = []
    for check in checks:
        owner = target.get(check["path"], owner_token)
        other = target.get(check["path"], other_token)
        no_login = target.get(check["path"])
        result, reason = decide(check["private_text"], owner, other, no_login)
        results.append(
            {
                "result": result,
                "name": check["name"],
                "path": check["path"],
                "owner": owner.status_code,
                "other": other.status_code,
                "no_login": no_login.status_code,
                "reason": reason,
            }
        )
    return results


def print_results(results):
    """Show the results in the terminal."""
    for row in results:
        print(f"{row['result']:<11} {row['name']} ({row['path']})")
        print(
            f"{'':<11} owner {row['owner']}, other user {row['other']}, "
            f"no login {row['no_login']}: {row['reason']}"
        )


def write_report(results, base_url, path):
    """Save the results as a Markdown table, without tokens or response bodies."""
    lines = [
        "# BOLA check report",
        "",
        f"Target: {base_url}",
        "",
        "| Result | Check | Path | Owner | Other user | No login | Reason |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in results:
        cells = [
            row["result"],
            row["name"],
            row["path"],
            row["owner"],
            row["other"],
            row["no_login"],
            row["reason"],
        ]
        # A | inside a cell would break the table.
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in cells) + " |")
    with open(path, "w", encoding="utf-8") as file:
        file.write("\n".join(lines) + "\n")


def exit_code(results):
    """1 if anything is vulnerable, 2 if a check could not run, otherwise 0."""
    found = {row["result"] for row in results}
    if VULNERABLE in found:
        return 1
    if ERROR in found:
        return 2
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Check an API for BOLA (IDOR) bugs using two test accounts."
    )
    parser.add_argument("config", help="JSON config file, see config.example.json")
    parser.add_argument("--report", metavar="FILE", help="also save the results as Markdown")
    parser.add_argument(
        "--delay", type=float, default=0.5, help="seconds between requests (default: 0.5)"
    )
    args = parser.parse_args()

    # Tokens come from the environment so they never end up in a committed file.
    owner_token = os.environ.get("OWNER_TOKEN", "").strip()
    other_token = os.environ.get("OTHER_TOKEN", "").strip()
    if not owner_token or not other_token:
        print("Set OWNER_TOKEN and OTHER_TOKEN first, see README.md", file=sys.stderr)
        return 2

    try:
        config = load_config(args.config)
        target = Target(config["base_url"], config.get("extra_headers"), args.delay)
        confirm_accounts(target, config["profile_path"], owner_token, other_token)
        results = run_checks(target, config["checks"], owner_token, other_token)
        print_results(results)
        if args.report:
            write_report(results, target.base_url, args.report)
            print(f"\nReport saved to {args.report}")
    except (OSError, ValueError, requests.RequestException) as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 2
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())
