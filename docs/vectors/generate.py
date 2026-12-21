import hashlib
import json
import subprocess
from pathlib import Path


def aes_ecb_encrypt_block(key: bytes, block: bytes) -> bytes:
    result = subprocess.run(
        ["openssl", "enc", "-aes-256-ecb", "-nopad", "-K", key.hex()],
        input=block,
        capture_output=True,
        check=True,
    )
    return result.stdout


def aes_ecb_decrypt_block(key: bytes, block: bytes) -> bytes:
    result = subprocess.run(
        ["openssl", "enc", "-d", "-aes-256-ecb", "-nopad", "-K", key.hex()],
        input=block,
        capture_output=True,
        check=True,
    )
    return result.stdout


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def ige_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    previous_cipher = iv[:16]
    previous_plain = iv[16:]
    output = bytearray()
    for index in range(0, len(data), 16):
        block = data[index : index + 16]
        encrypted = aes_ecb_encrypt_block(key, xor(block, previous_cipher))
        out = xor(encrypted, previous_plain)
        output += out
        previous_cipher = out
        previous_plain = block
    return bytes(output)


def mtproto2_keys(auth_key: bytes, msg_key: bytes, offset: int):
    a = hashlib.sha256(msg_key + auth_key[offset : offset + 32]).digest()
    b = hashlib.sha256(auth_key[32 + offset : 48 + offset] + msg_key + auth_key[48 + offset : 64 + offset]).digest()
    aes_key = a[:8] + b[8:24] + a[24:32]
    aes_iv = b[:8] + a[8:24] + b[24:32]
    return aes_key, aes_iv


def legacy_keys(auth_key: bytes, msg_key: bytes, offset: int):
    a = hashlib.sha1(msg_key + auth_key[offset : offset + 32]).digest()
    b = hashlib.sha1(auth_key[32 + offset : 48 + offset] + msg_key + auth_key[48 + offset : 64 + offset]).digest()
    c = hashlib.sha1(auth_key[64 + offset : 96 + offset] + msg_key).digest()
    d = hashlib.sha1(msg_key + auth_key[96 + offset : 128 + offset]).digest()
    aes_key = a[:8] + b[8:20] + c[4:16]
    aes_iv = a[8:20] + b[:8] + c[16:20] + d[:8]
    return aes_key, aes_iv


def main() -> None:
    auth_key = bytes((index * 7 + 11) % 256 for index in range(256))
    plaintext = bytes((index * 13 + 5) % 256 for index in range(192))
    msg_key = hashlib.sha256(auth_key[88:120] + plaintext).digest()[8:24]

    vectors = {
        "auth_key": auth_key.hex(),
        "plaintext": plaintext.hex(),
        "msg_key": msg_key.hex(),
    }
    for offset, label in ((0, "client_to_server"), (8, "server_to_client")):
        aes_key, aes_iv = mtproto2_keys(auth_key, msg_key, offset)
        legacy_key, legacy_iv = legacy_keys(auth_key, msg_key, offset)
        vectors[label] = {
            "offset": offset,
            "aes_key": aes_key.hex(),
            "aes_iv": aes_iv.hex(),
            "ciphertext": ige_encrypt(aes_key, aes_iv, plaintext).hex(),
            "legacy_key": legacy_key.hex(),
            "legacy_iv": legacy_iv.hex(),
            "legacy_ciphertext": ige_encrypt(legacy_key, legacy_iv, plaintext).hex(),
        }

    short = plaintext[:64]
    vectors["short_plaintext"] = short.hex()
    vectors["short_ciphertext"] = ige_encrypt(
        bytes.fromhex(vectors["client_to_server"]["aes_key"]),
        bytes.fromhex(vectors["client_to_server"]["aes_iv"]),
        short,
    ).hex()
    vectors["decrypted"] = ige_encrypt(
        bytes.fromhex(vectors["client_to_server"]["aes_key"]),
        bytes.fromhex(vectors["client_to_server"]["aes_iv"]),
        ige_encrypt(
            bytes.fromhex(vectors["client_to_server"]["aes_key"]),
            bytes.fromhex(vectors["client_to_server"]["aes_iv"]),
            short,
        ),
    ).hex()

    target = Path(__file__).with_name("mtproto-vectors.json")
    target.write_text(json.dumps(vectors, indent=2) + "\n")
    print(f"wrote {target}")


if __name__ == "__main__":
    main()
