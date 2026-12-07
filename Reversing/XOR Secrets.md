# Module 16 — XOR Secrets

## Challenge Overview

A reverse-engineering challenge where an ELF binary (`chall`) reads a
user-supplied flag, XOR-encrypts it, and compares it against a
hardcoded encrypted string. To find the flag, the XOR key must be
recovered and applied to the encrypted bytes.

## Analysis

Disassembling the binary's `xor` function shows the core operation:

```asm
xor    $0xffffff81,%edx   ; XOR each byte of the buffer with 0x81
```

The function loops over **26 bytes** (loop bound `0x19`, i.e. indices
`0`–`25`) of the input buffer, XOR-ing every byte with the single-byte
key `0x81`.

In `main`, the program:

1. Reads user input into a buffer.
2. Calls `xor()` to XOR-encrypt it in place.
3. Compares the result via `strcmp()` against a hardcoded
   pre-encrypted string (built from `movabs` immediates).
4. Prints `"Flag is correct"` or `"Incorrect flag"` accordingly.

Since XOR is its own inverse, decrypting any XOR-encrypted string
produced by this scheme just means XOR-ing every byte with the same
key: `0x81`.

## Solution

```python
encrypted = b'\xc7\xcd\xc0\xc6\xfa\xd2\xf5\xf3\xb0\xef\xe6\xde\xd9\xb1\xd3\xde\xd3\xb2\xf7\xb2\xf3\xf2\xb0\xef\xe6\xfc'
key = 0x81

flag = bytes([b ^ key for b in encrypted])
print(flag)
```

**Output:**

```
FLAG{Str1ng_X0R_R3v3rs1ng}
```

## Flag

```
FLAG{Str1ng_X0R_R3v3rs1ng}
```
