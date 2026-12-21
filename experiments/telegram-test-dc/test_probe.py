import contextlib
import io
import unittest
from unittest.mock import AsyncMock

import probe


class ProbeTests(unittest.IsolatedAsyncioTestCase):
    def test_config_validation(self):
        self.assertEqual(probe.configuration({"TG_API_ID": "42", "TG_API_HASH": "a" * 32}), (42, "a" * 32))
        with self.assertRaises(ValueError):
            probe.configuration({"TG_API_ID": "0", "TG_API_HASH": "secret"})

    def test_test_phone_only(self):
        self.assertEqual(probe.test_phone({"TG_TEST_PHONE": "+9996621234"}), "9996621234")
        with self.assertRaises(ValueError):
            probe.test_phone({"TG_TEST_PHONE": "+15551234567"})

    async def test_connect_does_not_login_or_send(self):
        client = AsyncMock()
        with contextlib.redirect_stdout(io.StringIO()):
            await probe.run(client, False, False, {})
        client.connect.assert_awaited_once()
        client.disconnect.assert_awaited_once()
        client.sign_in.assert_not_awaited()
        client.send_message.assert_not_awaited()

    async def test_disconnect_on_failure(self):
        client = AsyncMock()
        client.connect.side_effect = RuntimeError("test")
        with self.assertRaises(RuntimeError):
            await probe.run(client, False, False, {})
        client.disconnect.assert_awaited_once()

    async def test_login_and_send_only_to_self(self):
        client = AsyncMock()
        client.is_user_authorized.return_value = False
        client.get_me.return_value = object()
        with contextlib.redirect_stdout(io.StringIO()):
            await probe.run(client, True, True, {"TG_TEST_PHONE": "9996621234"}, lambda _: "22222")
        client.sign_in.assert_awaited_once_with(phone="9996621234", code="22222")
        client.send_message.assert_awaited_once_with("me", "mtcore test environment connectivity check")
        client.disconnect.assert_awaited_once()

    async def test_send_requires_login(self):
        client = AsyncMock()
        with self.assertRaises(ValueError):
            await probe.run(client, False, True, {})
        client.connect.assert_not_awaited()

class HandshakeTests(unittest.IsolatedAsyncioTestCase):
    async def test_pong_and_disconnect(self):
        import handshake_probe
        sender = AsyncMock()
        sender.send.return_value.ping_id = handshake_probe.PING_ID
        with contextlib.redirect_stdout(io.StringIO()):
            await handshake_probe.probe(sender, object(), object())
        sender.connect.assert_awaited_once()
        sender.send.assert_awaited_once()
        sender.disconnect.assert_awaited_once()

    async def test_invalid_pong_disconnects(self):
        import handshake_probe
        sender = AsyncMock()
        sender.send.return_value.ping_id = 0
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
            await handshake_probe.probe(sender, object(), object())
        sender.disconnect.assert_awaited_once()


class ProductionProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_production_config_disconnects(self):
        import production_probe
        client = AsyncMock()
        client.return_value.test_mode = False
        with contextlib.redirect_stdout(io.StringIO()):
            await production_probe.probe(client, object())
        client.connect.assert_awaited_once()
        client.disconnect.assert_awaited_once()
        client.send_message.assert_not_awaited()

    async def test_test_environment_rejected(self):
        import production_probe
        client = AsyncMock()
        client.return_value.test_mode = True
        with self.assertRaises(RuntimeError):
            await production_probe.probe(client, object())
        client.disconnect.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
