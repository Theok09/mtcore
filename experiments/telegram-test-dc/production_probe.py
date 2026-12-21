import asyncio
import os
import sys

from probe import configuration


async def probe(client, request):
    try:
        await client.connect()
        config = await client(request)
        if config.test_mode:
            raise RuntimeError("The endpoint reported a test environment.")
        print("Connected to the production Telegram server; configuration received.")
        print("No login was attempted, and API Hash was not verified.")
    finally:
        await client.disconnect()


def main():
    try:
        api_id, api_hash = configuration(os.environ)
        from telethon import TelegramClient, functions
        client = TelegramClient(None, api_id, api_hash, timeout=10, connection_retries=1, retry_delay=1)
        asyncio.run(asyncio.wait_for(probe(client, functions.help.GetConfigRequest()), 120))
        return 0
    except (ValueError, ImportError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Production probe failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
