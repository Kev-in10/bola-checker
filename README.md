# BOLA Checker

A Python command-line tool that checks an API for Broken Object Level Authorization (BOLA, also called IDOR). This is the bug where one logged-in user can read another user's data by requesting its ID. It is number one on the [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/).

## How it works

The tool uses two test accounts. For each path in the config file, it sends the same GET request as the owner, as the other user and with no login. Then it looks for a piece of text that only the owner should see, such as the owner's email address.

| Result | Meaning |
| --- | --- |
| `VULNERABLE` | The private text was returned to the other user or without a login |
| `PROTECTED` | Both were refused with 401, 403 or 404 |
| `REVIEW` | The private text did not leak, but a status code was unusual, so check by hand |
| `ERROR` | The owner could not read the object, so the check proves nothing |

Two choices help avoid false results:

- **It compares text, not only status codes.** Some APIs refuse access with `200 OK` and an error message. A check on status codes alone would report that as a bug.
- **It confirms both accounts first.** If the second token had expired, every endpoint would look protected.

## Try it on the demo API

`demo_api.py` is a small local API with two deliberate bugs. You need Python 3.9 or newer.

### Linux or macOS

Start the demo API:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python demo_api.py
```

Run the checker in a second terminal, in the same folder:

```bash
export OWNER_TOKEN=alice-demo-token
export OTHER_TOKEN=bob-demo-token
.venv/bin/python bola_checker.py config.example.json
```

### Windows (PowerShell)

Start the demo API:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python demo_api.py
```

Run the checker in a second window, in the same folder:

```powershell
$env:OWNER_TOKEN = "alice-demo-token"
$env:OTHER_TOKEN = "bob-demo-token"
.venv\Scripts\python bola_checker.py config.example.json
```

### Output

```text
VULNERABLE  Order details (/api/orders/101)
            owner 200, other user 200, no login 401: another logged-in user can read the owner's data
VULNERABLE  Receipt (/api/receipts/101)
            owner 200, other user 200, no login 200: the data is returned without any login
PROTECTED   Invoice (/api/invoices/101)
            owner 200, other user 404, no login 401: only the owner can read it
REVIEW      Delivery address (/api/addresses/101)
            owner 200, other user 200, no login 200: nothing leaked, but a status code is unusual, check by hand
```

## Check a real API

Only test systems you own or have written permission to test. For a bug bounty target, first read the program's scope and its rules on automated tools.

1. Create two accounts on the target. In the first one, create an object such as an order.
2. Copy `config.example.json` to `config.json` and fill it in:

   | Field | Value |
   | --- | --- |
   | `base_url` | Address of the API, such as `https://api.example.com` |
   | `profile_path` | A path that returns the logged-in user's own profile |
   | `extra_headers` | Optional headers for every request, such as one a bug bounty program asks for |
   | `name` | Any label for the check |
   | `path` | Path of an object that belongs to the first account |
   | `private_text` | Text in that object that only its owner should see |

3. Set `OWNER_TOKEN` and `OTHER_TOKEN` to the bearer tokens of the two accounts.
4. Run the checker with your config, and add `--report report.md` to save the results.

The tool sends only GET requests, waits 0.5 seconds before each one (change this with `--delay`) and does not follow redirects. Reports leave out tokens and response bodies, and Git ignores `config.json` and `report.md`.

The exit code is 1 if anything is vulnerable, 2 if a check could not run and 0 otherwise, so the tool can also run in a CI pipeline.

## Fixing the bug

Checking that a user is logged in is not enough. Each request for an object must also check that the object belongs to that user, as the invoice route in `demo_api.py` does:

```python
if order is None or order["owner_id"] != user["id"]:
    return jsonify(error="not found"), 404
```

Answering 404 instead of 403 also avoids revealing which IDs exist.

## Limits

- It supports only APIs that use bearer tokens.
- It tests reading data, not changing or deleting it.
- It does not guess IDs. You supply paths from your own test account.

## Roadmap

- [ ] Cookie-based logins
- [ ] `--proxy` option to view the requests in Burp Suite
- [ ] JSON report
- [ ] Tests on every push with GitHub Actions

## Tests

```bash
.venv/bin/python -m pytest
```
