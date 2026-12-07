# Skill Issue — CTF Writeup

## Challenge

A text file (`skill issue.txt`) contains what looks like a flag:

```
since this is only a sanity challenge here you go... flag{4r3_y0u_st1ll_s4n3} flaggss
```

The challenge hints that this is **not** the real flag, and that hidden/non-printable characters are involved.

## Analysis

Inspecting the raw file byte-by-byte (rather than the terminal-rendered text — invisible characters are often stripped or mangled by copy/paste) revealed a cluster of Unicode codepoints immediately after the fake flag, all falling in the range:

```
U+E0100 – U+E01EF   (Variation Selectors Supplement)
```

These characters render as **completely invisible** in most fonts/terminals, which is why `cat` and the terminal display showed nothing between the fake flag and `flaggss`.

This is a known steganography technique — **variation selector smuggling** — where arbitrary byte data is encoded as a sequence of invisible variation selector characters appended to visible text (popularized by tools like emoji/text "encoders" that hide payloads in plain sight).

### Decoding scheme

Each invisible character maps back to one byte:

| Codepoint range        | Byte value formula          |
|-------------------------|------------------------------|
| `U+FE00` – `U+FE0F`     | `byte = codepoint - 0xFE00`  |
| `U+E0100` – `U+E01EF`   | `byte = codepoint - 0xE0100 + 16` |

## Solution Script

```python
with open('skill issue.txt', 'r', encoding='utf-8') as f:
    text = f.read()

hidden = [ord(ch) for ch in text if ord(ch) > 0x2000]

decoded = ''
for cp in hidden:
    if 0xFE00 <= cp <= 0xFE0F:
        byte = cp - 0xFE00
    elif 0xE0100 <= cp <= 0xE01EF:
        byte = cp - 0xE0100 + 16
    else:
        byte = None
    decoded += chr(byte) if byte is not None else '?'

print("Decoded flag:", decoded)
```

## Result

```
flag{y0u_$h0u1d_h4v3_n0t_trust3d_m3}
```

## Takeaway

Never trust a flag at face value in a stego challenge — always inspect the raw bytes/codepoints of a file, not just its rendered/terminal output. Invisible Unicode characters (zero-width joiners, variation selectors, tag characters, etc.) are a common way to hide secondary payloads in plain sight.
