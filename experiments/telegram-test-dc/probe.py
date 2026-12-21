import argparse
import asyncio
import os
import re
import sys

TEST_DC_ID = 2
TEST_DC_HOST = "149.154.167.40"
TEST_DC_PORT = 80


def configuration(environ):
    api_id = environ.get("TG_API_ID", "")
    api_hash = environ.get("TG_API_HASH", "")
    if not api_id.isdecimal() or int(api_id) <= 0 or not re.fullmatch(r"[0-9a-fA-F]{32}", api_hash):
        raise ValueError("Set TG_API_ID and TG_API_HASH to your own Telegram application credentials.")
    return int(api_id), api_hash


def test_phone(environ):
    phone = environ.get("TG_TEST_PHONE", "").removeprefix("+")
    if not re.fullmatch(r"999662[0-9]{4}", phone):
        raise ValueError("Set TG_TEST_PHONE to a DC 2 test number in the form 999662YYYY.")
    return phone


async def run(client, login, send_self, environ, read_code=input):
    if send_self and not login:
        raise ValueError("--send-self requires --login.")
    phone = test_phone(environ) if login else None
    try:
        await client.connect()
        print("Connected to the Telegram test server.")
        if not login:
            print("Login and message sending were not attempted.")
            return
        if not await client.is_user_authorized():
            await client.send_code_request(phone)
            code = read_code("Telegram test login code: ").strip()
            await client.sign_in(phone=phone, code=code)
        account = await client.get_me()
        if account is None:
            raise RuntimeError("The server did not return an authenticated account.")
        print("Test account authenticated successfully.")
        if send_self:
            await client.send_message("me", "mtcore test environment connectivity check")
            print("Test message sent to Saved Messages in the test account.")
    finally:
        await client.disconnect()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Connect to Telegram test DC 2 using an in-memory Telethon session.")
    parser.add_argument("--login", action="store_true", help="Authenticate using TG_TEST_PHONE and an interactive code.")
    parser.add_argument("--send-self", action="store_true", help="Send a test message to the test account's Saved Messages; requires --login.")
    args = parser.parse_args(argv)
    try:
        api_id, api_hash = configuration(os.environ)
        if args.send_self and not args.login:
            raise ValueError("--send-self requires --login.")
        if args.login:
            test_phone(os.environ)
        from telethon import TelegramClient
        client = TelegramClient(None, api_id, api_hash, connection_retries=1, retry_delay=1, timeout=10)
        client.session.set_dc(TEST_DC_ID, TEST_DC_HOST, TEST_DC_PORT)
        asyncio.run(asyncio.wait_for(run(client, args.login, args.send_self, os.environ), timeout=120))
        return 0
    except (ValueError, ImportError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Test server probe failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
