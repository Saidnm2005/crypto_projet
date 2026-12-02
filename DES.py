from BlockCipher import BlockCipher


def _permute(value, table, width):
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (width - pos)) & 1)
    return out


def _inverse_table(table):
    inverse = [0] * len(table)
    for i, pos in enumerate(table):
        inverse[pos - 1] = i + 1
    return inverse


_MASK28 = (1 << 28) - 1
_MASK32 = (1 << 32) - 1


class DES(BlockCipher):
    """Data Encryption Standard: 64-bit blocks, 56 effective key bits, 16 Feistel rounds."""

    block_size = 8

    IP = (58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
          62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
          57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
          61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7)
    FP = _inverse_table(IP)
    E = (32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
         8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
         16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
         24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1)
    P = (16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
         2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25)
    PC1 = (57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
           10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
           63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
           14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4)
    PC2 = (14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
           23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
           41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
           44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32)
    SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
    SBOXES = tuple(tuple(map(int, row.split())) for row in """
14  4 13  1  2 15 11  8  3 10  6 12  5  9  0  7  0 15  7  4 14  2 13  1 10  6 12 11  9  5  3  8  4  1 14  8 13  6  2 11 15 12  9  7  3 10  5  0 15 12  8  2  4  9  1  7  5 11  3 14 10  0  6 13
15  1  8 14  6 11  3  4  9  7  2 13 12  0  5 10  3 13  4  7 15  2  8 14 12  0  1 10  6  9 11  5  0 14  7 11 10  4 13  1  5  8 12  6  9  3  2 15 13  8 10  1  3 15  4  2 11  6  7 12  0  5 14  9
10  0  9 14  6  3 15  5  1 13 12  7 11  4  2  8 13  7  0  9  3  4  6 10  2  8  5 14 12 11 15  1 13  6  4  9  8 15  3  0 11  1  2 12  5 10 14  7  1 10 13  0  6  9  8  7  4 15 14  3 11  5  2 12
 7 13 14  3  0  6  9 10  1  2  8  5 11 12  4 15 13  8 11  5  6 15  0  3  4  7  2 12  1 10 14  9 10  6  9  0 12 11  7 13 15  1  3 14  5  2  8  4  3 15  0  6 10  1 13  8  9  4  5 11 12  7  2 14
 2 12  4  1  7 10 11  6  8  5  3 15 13  0 14  9 14 11  2 12  4  7 13  1  5  0 15 10  3  9  8  6  4  2  1 11 10 13  7  8 15  9 12  5  6  3  0 14 11  8 12  7  1 14  2 13  6 15  0  9 10  4  5  3
12  1 10 15  9  2  6  8  0 13  3  4 14  7  5 11 10 15  4  2  7 12  9  5  6  1 13 14  0 11  3  8  9 14 15  5  2  8 12  3  7  0  4 10  1 13 11  6  4  3  2 12  9  5 15 10 11 14  1  7  6  0  8 13
 4 11  2 14 15  0  8 13  3 12  9  7  5 10  6  1 13  0 11  7  4  9  1 10 14  3  5 12  2 15  8  6  1  4 11 13 12  3  7 14 10 15  6  8  0  5  9  2  6 11 13  8  1  4 10  7  9  5  0 15 14  2  3 12
13  2  8  4  6 15 11  1 10  9  3 14  5  0 12  7  1 15 13  8 10  3  7  4 12  5  6 11  0 14  9  2  7 11  4  1  9 12 14  2  0  6 10 13 15  3  5  8  2  1 14  7  4 10  8 13 15 12  9  0  3  5  6 11
""".strip().splitlines())

    def __init__(self, key):
        if len(key) != 8:
            raise ValueError("DES key must be exactly 8 bytes")
        self.round_keys = self.key_schedule(key)

    def key_schedule(self, key):
        """PC-1 -> 28-bit rotations -> PC-2: derive sixteen 48-bit subkeys."""
        value = self.permuted_choice_1(key)
        c, d = value >> 28, value & _MASK28
        keys = []
        for shift in self.SHIFTS:
            c = ((c << shift) | (c >> (28 - shift))) & _MASK28
            d = ((d << shift) | (d >> (28 - shift))) & _MASK28
            keys.append(_permute((c << 28) | d, self.PC2, 56))
        return keys

    @classmethod
    def permuted_choice_1(cls, key):
        """PC-1: drop the 8 parity bits and keep 56 effective key bits."""
        return _permute(int.from_bytes(key, "big"), cls.PC1, 64)

    def initial_permutation(self, block):
        """IP: permute the 64-bit plaintext block before the Feistel rounds."""
        return _permute(int.from_bytes(block, "big"), self.IP, 64)

    def final_permutation(self, value):
        """IP^-1 (FP): inverse of IP applied to R16 || L16."""
        return _permute(value, self.FP, 64).to_bytes(8, "big")

    def feistel_function(self, right, key):
        """F: expansion E, XOR with Ki, 8 S-boxes, then permutation P."""
        value = _permute(right, self.E, 32) ^ key
        out = 0
        for i, box in enumerate(self.SBOXES):
            chunk = (value >> (42 - 6 * i)) & 0x3F
            row = ((chunk >> 4) & 2) | (chunk & 1)
            col = (chunk >> 1) & 0xF
            out = (out << 4) | box[row * 16 + col]
        return _permute(out, self.P, 32)

    def feistel_round(self, left, right, key):
        """One Feistel round: (L, R) -> (R, L XOR F(R, Ki))."""
        return right, left ^ self.feistel_function(right, key)

    def _process_block(self, block, keys):
        value = self.initial_permutation(block)
        left, right = value >> 32, value & _MASK32
        for key in keys:
            left, right = self.feistel_round(left, right, key)
        return self.final_permutation((right << 32) | left)

    def encrypt_block(self, block):
        if len(block) != 8:
            raise ValueError("DES block must be 8 bytes")
        return self._process_block(block, self.round_keys)

    def decrypt_block(self, block):
        if len(block) != 8:
            raise ValueError("DES block must be 8 bytes")
        return self._process_block(block, self.round_keys[::-1])
