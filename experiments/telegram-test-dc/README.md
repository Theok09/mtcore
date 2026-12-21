# Telegram test-server experiment

This standalone Python experiment uses Telethon 1.46.0 and an in-memory session to explore a vertical slice against Telegram's test DC 2. It does not use or validate mtcore's Rust transport, TL codec, state machine, or cryptography. No account data or session key is persisted by this experiment. The test-server probe does not connect to Telegram production servers; the explicitly named production probe described below does.

## Setup

Install Python 3.9 or newer, create a virtual environment, and install `requirements.txt`:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r experiments/telegram-test-dc/requirements.txt
```

Set `TG_API_ID` and `TG_API_HASH` in your local shell to credentials from your own Telegram developer application. Do not commit credentials or paste them in logs. The values are required even for the connect-only probe.

```sh
python experiments/telegram-test-dc/probe.py
```

The default command connects only. It does not request a login code or send a message. For an explicit test-account login, set `TG_TEST_PHONE` to a DC 2 test number in the form `999662YYYY`, then run:

```sh
python experiments/telegram-test-dc/probe.py --login
```

Enter the login code interactively. To also send a fixed test message to the test account's own Saved Messages, explicitly add `--send-self`. Test accounts are shared test-environment identities; do not put sensitive information in them. A new in-memory session is created each run.

```sh
python experiments/telegram-test-dc/probe.py --login --send-self
```

`python -m unittest discover -s experiments/telegram-test-dc -p 'test_*.py'` runs offline mocked tests and never connects or sends a real message. Successful TCP connection alone does not establish an authenticated session or MTProto interoperability.

References: https://docs.telethon.dev/en/stable/developing/test-servers.html and https://core.telegram.org/api/obtaining_api_id.

## Rust TCP and transport-preamble smoke test

```sh
cargo run --locked -p mtcore-framing --example test_dc_probe
```

This opens a TCP connection to test DC 2 and sends the abridged transport preamble from `mtcore-framing`. It does not send an MTProto request, read or validate a server response, perform a handshake, or authenticate. It requires external network access; it is not run in CI.

## Handshake and encrypted ping without login

```sh
python experiments/telegram-test-dc/handshake_probe.py
```

This separate Telethon-based probe creates a temporary authorization key with test DC 2, sends an encrypted MTProto ping and validates its pong. It does not need `TG_API_ID`, does not log in, send a chat message or save a session. It exercises Telethon's MTProto implementation, not the Rust `mtcore` handshake. The key is held only in memory.

## Production connection-only probe

An explicit separate command uses Telethon's default production endpoint and an in-memory session:

```sh
python experiments/telegram-test-dc/production_probe.py
```

It requires the same `TG_API_ID` and `TG_API_HASH` environment variables. The command connects and requests server configuration, verifies that the configuration is not marked as test, and disconnects. It does not request a code, log in, send a chat message, persist a session, or validate the API Hash for login. It does not use mtcore's Rust protocol core.
