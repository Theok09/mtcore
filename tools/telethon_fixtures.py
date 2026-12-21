import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from telethon import __version__
from telethon.tl.tlobject import TLObject
from telethon.network.connection.tcpabridged import AbridgedPacketCodec
from telethon.network.connection.tcpintermediate import IntermediatePacketCodec
from telethon.network.connection.tcpfull import FullPacketCodec

if __version__ != "1.46.0":
    raise SystemExit("Telethon 1.46.0 is required")
root = Path(__file__).resolve().parents[1] / "specifications" / "fixtures"
lines = []
for length in [0, 1, 252, 253, 254, 255, 512]:
    lines.append(f"{length} {TLObject.serialize_bytes(bytes([0x5a]) * length).hex()}")
(root / "telethon-tl-1.46.0.txt").write_text("\n".join(lines) + "\n")
lines = []
for name, codec in [("abridged", AbridgedPacketCodec), ("intermediate", IntermediatePacketCodec), ("full", FullPacketCodec)]:
    for length in [4, 504, 508]:
        wire = codec(None).encode_packet(bytes([0x5a]) * length)
        lines.append(f"{name} {length} {wire.hex()}")
(root / "telethon-framing-1.46.0.txt").write_text("\n".join(lines) + "\n")
codec = FullPacketCodec(None)
lines = [codec.encode_packet(bytes([value]) * 4).hex() for value in [1, 2, 3, 4]]
(root / "telethon-full-sequence-1.46.0.txt").write_text("\n".join(lines) + "\n")
