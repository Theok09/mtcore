import asyncio
import collections
import logging
import sys

TEST_DC_HOST = "149.154.167.40"
TEST_DC_PORT = 80
TEST_DC_ID = 2
PING_ID = 27182818


async def probe(sender, connection, ping_request):
    try:
        await asyncio.wait_for(sender.connect(connection), timeout=45)
        print("Test-server MTProto handshake completed using Telethon.")
        pong = await asyncio.wait_for(sender.send(ping_request), timeout=15)
        if pong.ping_id != PING_ID:
            raise ValueError("The returned pong did not match the request.")
        print("Encrypted ping received a matching pong.")
    finally:
        await sender.disconnect()


def main():
    try:
        from telethon.network import MTProtoSender
        from telethon.network.connection.tcpabridged import ConnectionTcpAbridged
        from telethon.tl.functions import PingRequest
        logs = collections.defaultdict(lambda: logging.getLogger("mtcore-test"))
        sender = MTProtoSender(None, loggers=logs, retries=1, delay=1, auto_reconnect=False, connect_timeout=10)
        connection = ConnectionTcpAbridged(TEST_DC_HOST, TEST_DC_PORT, TEST_DC_ID, loggers=logs)
        asyncio.run(probe(sender, connection, PingRequest(ping_id=PING_ID)))
        return 0
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Test server handshake probe failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
