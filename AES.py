from BlockCipher import BlockCipher


def _gf_mul(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return result


def _gf_inverse(a):
    if not a:
        return 0
    result, power = 1, a
    for bit in bin(254)[2:]:
        result = _gf_mul(result, result)
        if bit == "1":
            result = _gf_mul(result, power)
    return result


def _make_sboxes():
    sbox = []
    for x in range(256):
        b = _gf_inverse(x)
        sbox.append(b ^ ((b << 1 | b >> 7) & 0xFF) ^ ((b << 2 | b >> 6) & 0xFF)
                    ^ ((b << 3 | b >> 5) & 0xFF) ^ ((b << 4 | b >> 4) & 0xFF) ^ 0x63)
    inverse = [0] * 256
    for x, y in enumerate(sbox):
        inverse[y] = x
    return bytes(sbox), bytes(inverse)


SBOX, INV_SBOX = _make_sboxes()
M2 = bytes(_gf_mul(2, x) for x in range(256))
M9 = bytes(_gf_mul(9, x) for x in range(256))
M11 = bytes(_gf_mul(11, x) for x in range(256))
M13 = bytes(_gf_mul(13, x) for x in range(256))
M14 = bytes(_gf_mul(14, x) for x in range(256))


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _shift_rows(state):
    return bytes(state[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4))


def _inv_shift_rows(state):
    return bytes(state[r + 4 * ((c - r) % 4)] for c in range(4) for r in range(4))


def _mix_columns(state):
    out = bytearray(16)
    for i in (0, 4, 8, 12):
        a, b, c, d = state[i:i + 4]
        t = a ^ b ^ c ^ d
        out[i:i + 4] = bytes((a ^ t ^ M2[a ^ b], b ^ t ^ M2[b ^ c],
                              c ^ t ^ M2[c ^ d], d ^ t ^ M2[d ^ a]))
    return bytes(out)


def _inv_mix_columns(state):
    out = bytearray(16)
    for i in (0, 4, 8, 12):
        a, b, c, d = state[i:i + 4]
        out[i:i + 4] = bytes((M14[a] ^ M11[b] ^ M13[c] ^ M9[d],
                              M9[a] ^ M14[b] ^ M11[c] ^ M13[d],
                              M13[a] ^ M9[b] ^ M14[c] ^ M11[d],
                              M11[a] ^ M13[b] ^ M9[c] ^ M14[d]))
    return bytes(out)


class AES(BlockCipher):
    """Advanced Encryption Standard (FIPS 197): 128-bit blocks, 10/12/14 rounds."""

    block_size = 16
    RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D)

    gf_mul = staticmethod(_gf_mul)
    gf_inverse = staticmethod(_gf_inverse)
    build_sboxes = staticmethod(lambda: (list(SBOX), list(INV_SBOX)))

    def __init__(self, key):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16, 24 or 32 bytes")
        self.nk = len(key) // 4
        self.nr = self.nk + 6
        self.round_keys = self.key_expansion(key)

    def key_expansion(self, key):
        """Key Expansion: derive Nr+1 round keys of 16 bytes from the master key."""
        words = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        for i in range(self.nk, 4 * (self.nr + 1)):
            temp = words[-1][:]
            if i % self.nk == 0:
                temp = [SBOX[b] for b in temp[1:] + temp[:1]]
                temp[0] ^= self.RCON[i // self.nk - 1]
            elif self.nk > 6 and i % self.nk == 4:
                temp = [SBOX[b] for b in temp]
            words.append([a ^ b for a, b in zip(words[-self.nk], temp)])
        return [bytes(b for word in words[4 * r:4 * r + 4] for b in word)
                for r in range(self.nr + 1)]

    @staticmethod
    def add_round_key(state, round_key):
        """AddRoundKey: XOR the state with the round key (self-inverse)."""
        return _xor(state, round_key)

    @staticmethod
    def sub_bytes(state):
        """SubBytes: non-linear S-box substitution (confusion)."""
        return bytes(SBOX[b] for b in state)

    @staticmethod
    def inv_sub_bytes(state):
        """InvSubBytes: inverse S-box substitution."""
        return bytes(INV_SBOX[b] for b in state)

    @staticmethod
    def shift_rows(state):
        """ShiftRows: rotate row r left by r positions (diffusion)."""
        return _shift_rows(state)

    @staticmethod
    def inv_shift_rows(state):
        """InvShiftRows: rotate row r right by r positions."""
        return _inv_shift_rows(state)

    @staticmethod
    def mix_columns(state):
        """MixColumns: GF(2^8) matrix multiplication applied to each column."""
        return _mix_columns(state)

    @staticmethod
    def inv_mix_columns(state):
        """InvMixColumns: inverse GF(2^8) matrix multiplication."""
        return _inv_mix_columns(state)

    def encrypt_block(self, block):
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        state = self.add_round_key(block, self.round_keys[0])
        for key in self.round_keys[1:-1]:
            state = self.mix_columns(self.shift_rows(self.sub_bytes(state)))
            state = self.add_round_key(state, key)
        state = self.shift_rows(self.sub_bytes(state))
        return self.add_round_key(state, self.round_keys[-1])

    def decrypt_block(self, block):
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        state = self.add_round_key(block, self.round_keys[-1])
        for key in reversed(self.round_keys[1:-1]):
            state = self.inv_mix_columns(
                self.add_round_key(self.inv_sub_bytes(self.inv_shift_rows(state)), key))
        state = self.inv_sub_bytes(self.inv_shift_rows(state))
        return self.add_round_key(state, self.round_keys[0])
