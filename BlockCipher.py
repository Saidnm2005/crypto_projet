
import os

# =============================================================================
# Base class: padding + modes of operation
# =============================================================================
class BlockCipher:
    """Block cipher base with PKCS#7 padding and ECB/CBC/CFB/OFB modes.

    Subclasses set `block_size` (bytes) and implement `encrypt_block(block)`
    and `decrypt_block(block)`. CFB uses 8-bit feedback, as in the course example.
    """

    block_size = 0

    def encrypt_block(self, block: bytes) -> bytes:
        raise NotImplementedError

    def decrypt_block(self, block: bytes) -> bytes:
        raise NotImplementedError

    # ---- padding -----------------------------------------------------------
    def pad(self, data: bytes) -> bytes:
        """PKCS#7 padding: append N bytes, each of value N (1 <= N <= block)."""
        n = self.block_size - (len(data) % self.block_size)
        return data + bytes([n]) * n

    def unpad(self, data: bytes) -> bytes:
        """Remove PKCS#7 padding; raise ValueError if it is malformed."""
        if not data or len(data) % self.block_size:
            raise ValueError("Invalid padded data length")
        n = data[-1]
        if n < 1 or n > self.block_size or data[-n:] != bytes([n]) * n:
            raise ValueError("Invalid PKCS#7 padding")
        return data[:-n]

    # ---- helpers -----------------------------------------------------------
    @staticmethod
    def _xor(a: bytes, b: bytes) -> bytes:
        """Byte-wise XOR of two equal-length byte strings."""
        return bytes(x ^ y for x, y in zip(a, b))

    def _blocks(self, data: bytes):
        """Split data into block_size chunks."""
        for i in range(0, len(data), self.block_size):
            yield data[i:i + self.block_size]

    def _prepare_iv(self, iv):
        """Return a valid IV and the prefix to store with the ciphertext."""
        generated = iv is None
        iv = os.urandom(self.block_size) if generated else bytes(iv)
        if len(iv) != self.block_size:
            raise ValueError(f"IV must be exactly {self.block_size} bytes")
        return iv, iv if generated else b""

    def _take_iv(self, ciphertext, iv):
        """Extract the IV from the ciphertext when no explicit IV is given."""
        if iv is None:
            iv, ciphertext = ciphertext[:self.block_size], ciphertext[self.block_size:]
        if len(iv) != self.block_size:
            raise ValueError(f"IV must be exactly {self.block_size} bytes")
        return bytes(iv), ciphertext

    # ---- public API --------------------------------------------------------
    def encrypt(self, plaintext: bytes, mode: str = "CBC", iv: bytes = None) -> bytes:
        """Encrypt arbitrary-length data in ECB, CBC, CFB or OFB mode.

        CBC needs padding. CFB/OFB are stream-like and need none. For CBC/CFB/OFB,
        a random IV is generated and prepended to the output if none is supplied.
        """
        mode = mode.upper()
        if mode == "ECB":
            data = self.pad(plaintext)
            return b"".join(self.encrypt_block(b) for b in self._blocks(data))
        if mode == "CBC":
            iv, prefix = self._prepare_iv(iv)
            data = self.pad(plaintext)
            prev, out = iv, []
            for block in self._blocks(data):
                prev = self.encrypt_block(self._xor(block, prev))
                out.append(prev)
            return prefix + b"".join(out)
        if mode == "CFB":
            iv, prefix = self._prepare_iv(iv)
            out = bytearray()
            register = iv
            for plain_byte in plaintext:
                key_byte = self.encrypt_block(register)[0]
                cipher_byte = plain_byte ^ key_byte
                out.append(cipher_byte)
                register = register[1:] + bytes([cipher_byte])
            return prefix + bytes(out)
        if mode == "OFB":
            iv, prefix = self._prepare_iv(iv)
            out = bytearray()
            stream = iv
            for i in range(0, len(plaintext), self.block_size):
                stream = self.encrypt_block(stream)
                out.extend(a ^ b for a, b in zip(plaintext[i:i + self.block_size], stream))
            return prefix + bytes(out)
        raise ValueError("mode must be 'ECB', 'CBC', 'CFB' or 'OFB'")

    def decrypt(self, ciphertext: bytes, mode: str = "CBC", iv: bytes = None) -> bytes:
        """Decrypt data produced by `encrypt`, reading the IV when needed."""
        mode = mode.upper()
        if mode == "ECB":
            data = b"".join(self.decrypt_block(b) for b in self._blocks(ciphertext))
            return self.unpad(data)
        if mode == "CBC":
            iv, ciphertext = self._take_iv(ciphertext, iv)
            prev, out = iv, []
            for block in self._blocks(ciphertext):
                out.append(self._xor(self.decrypt_block(block), prev))
                prev = block
            return self.unpad(b"".join(out))
        if mode == "CFB":
            iv, ciphertext = self._take_iv(ciphertext, iv)
            out = bytearray()
            register = iv
            for cipher_byte in ciphertext:
                key_byte = self.encrypt_block(register)[0]
                out.append(cipher_byte ^ key_byte)
                register = register[1:] + bytes([cipher_byte])
            return bytes(out)
        if mode == "OFB":
            iv, ciphertext = self._take_iv(ciphertext, iv)
            out = bytearray()
            stream = iv
            for i in range(0, len(ciphertext), self.block_size):
                stream = self.encrypt_block(stream)
                out.extend(a ^ b for a, b in zip(ciphertext[i:i + self.block_size], stream))
            return bytes(out)
        raise ValueError("mode must be 'ECB', 'CBC', 'CFB' or 'OFB'")
