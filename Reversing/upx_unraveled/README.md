# Module 8 — UPX Unraveled (CTF Writeup)

## Challenge
A statically-linked, UPX-packed ELF64 binary (`3966ddfb-9b40-4cac-b98c-cf01d750597b-chall`) had to be unpacked and reverse engineered to recover a hidden flag.

## Tools Used
- `file`, `strings`, `xxd`
- `upx` (v4.2.4)
- `radare2`

## Steps

### 1. Identify the binary
```bash
file 3966ddfb-9b40-4cac-b98c-cf01d750597b-chall
```
Result: ELF 64-bit LSB executable, x86-64, statically linked, no section headers.

### 2. Confirm UPX packing
```bash
upx -t 3966ddfb-9b40-4cac-b98c-cf01d750597b-chall
strings 3966ddfb-9b40-4cac-b98c-cf01d750597b-chall | grep -i upx
```
Confirmed UPX 3.96 packed binary (test passed cleanly, no corrupted header tricks).

### 3. Unpack
```bash
cp 3966ddfb-9b40-4cac-b98c-cf01d750597b-chall chall_packed
upx -d chall_packed -o chall_unpacked
```
Unpacked successfully (768,523 bytes decompressed from 317,040 bytes).

### 4. Search for the flag string
Initial `strings | grep -i flag` only returned a truncated `FLAG{CybH`. Using `radare2`:
```
iz~FLAG      # only scans recognized string sections — missed it
izz~FLAG     # scans whole binary — found it in .text at 0x401666
```

The flag was **not** stored as a plain string in `.rodata`. Instead, it was embedded as a series of `movabs` (mov reg, imm64) instructions in `.text` — a common anti-`strings` obfuscation technique, since each 8-byte chunk of the flag is hidden inside an instruction's immediate operand rather than sitting in a readable data section.

### 5. Extract and reconstruct the flag
```bash
xxd -s 0x1666 -l 128 chall_unpacked
```
This revealed the raw bytes of each 8-byte immediate chunk being written into a stack buffer via a sequence of `mov [rbp-N], reg` instructions.

**Key trap:** the stack writes overlapped by one byte at one point in the sequence (`[rbp-0x18]` write and the following `[rbp-0x11]` write shared a boundary byte). Naively concatenating all raw chunks produced a spurious duplicate underscore. Accounting for the 1-byte overlap gave the correct flag.

## Flag
```
FLAG{Cyb3rS3cur1ty_1s_Th3_Sh13ld_Pr0t3ct1ng_Th3_D1g1t4l_R3alm}
```

## Key Takeaways
- Always try `upx -d` first — not every UPX challenge corrupts the header to block standard unpacking.
- `strings`/`iz` can miss or truncate strings that are built at runtime from instruction immediates rather than stored as static data.
- When reconstructing data from raw disassembly byte-by-byte, watch for overlapping memory writes — they can silently merge adjacent bytes and produce an incorrect result if chunks are concatenated naively.
- `radare2`'s `izz` (whole-binary string scan) catches strings that `iz` (section-aware scan) misses.
