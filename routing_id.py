from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import os, time

def generate_routing_id(public_key_bytes: bytes,
                        salt: str = 'This-is-salt-value-to-generate-routing-id',
                        info_prefix: bytes = b"Meshenger-v1-generate-routing-id",
                        length: int = 8,
                        epoch_hours: int = 2) -> bytes:
    """
    Generate a dynamic routing ID bound to a static public key,
    rotating every `epoch_hours`.
    """

    # Compute epoch index (e.g., 2-hour windows)
    epoch_seconds = epoch_hours * 3600
    epoch_index = int(time.time() // epoch_seconds)
    epoch_bytes = epoch_index.to_bytes(8, "big")  # 8-byte epoch counter

    # Combine info with epoch
    info = info_prefix + b"|" + epoch_bytes

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt.encode(),
        info=info,
    )

    routing_id = hkdf.derive(public_key_bytes)
    return routing_id


def verify_routing_id(routing_id: bytes, public_static_key: bytes):
    return routing_id.hex() == generate_routing_id(public_static_key).hex()

def routing_id_to_ip_style(routing_id: bytes) -> str:
    """
    Convert raw routing ID bytes into an IP-like dotted decimal string.
    Example: b'\xC0\xA8\x01\x01' -> "192.168.1.1"
    """
    return ".".join(str(b) for b in routing_id)

def ip_style_to_routing_id(ip_string: str) -> bytes:
    """
    Convert an IP-like dotted decimal string back into raw routing ID bytes.
    Example: "192.168.1.1" -> b'\xC0\xA8\x01\x01'
    """
    numbers = [int(part) for part in ip_string.split(".")]
    return bytes(numbers)

# --- Example usage ---
# 1. Generate static key pair
static_private_key = x25519.X25519PrivateKey.generate()
static_public_key = static_private_key.public_key()

# 2. Serialize public key
public_bytes = static_public_key.public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
)

# 3. Generate routing ID (rotates every 2 hours)
routing_id = generate_routing_id(public_bytes)

print("Static Public Key (hex):", public_bytes.hex())
print("Routing ID (hex):", routing_id.hex())
print("Routing ID (IP style):", routing_id_to_ip_style(routing_id))
print("Routing ID (Convert back to hex from IP style):", ip_style_to_routing_id(routing_id_to_ip_style(routing_id)).hex())



print("Routing ID length:", len(routing_id), "bytes")


print("Verified routing ID with public key:", verify_routing_id(routing_id, public_bytes))