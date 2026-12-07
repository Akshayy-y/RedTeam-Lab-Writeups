# RevCLG — Reverse Engineering Writeup

## Challenge Info

- **File**: `revclg`
- **Type**: ELF 64-bit LSB PIE executable, x86-64, dynamically linked, not stripped
- **Category**: Reverse Engineering
- **Goal**: Analyze the binary, satisfy its password check, and recover the hidden flag.

## Static Analysis

Checking the binary's symbols reveals two custom functions besides `main`:

```
0000000000001169 T check_password
0000000000001202 T main
```

### `main`

```asm
lea rax, [rbp-0x40]
lea rdi, "Enter the password: "
call printf
lea rax, [rbp-0x40]
mov rsi, rax
lea rdi, "%49s"
call __isoc99_scanf
lea rax, [rbp-0x40]
mov rdi, rax
call check_password
```

`main` simply prints a prompt, reads up to 49 characters of user input with `scanf("%49s", buf)`, and passes the buffer to `check_password`.

### `check_password`

The function builds a hardcoded buffer on the stack using a series of overlapping 8-byte `movabs`/`mov` writes:

```asm
movabs rax, 0x337633727b465443
movabs rdx, 0x73695f676e317372
mov [rbp-0x20], rax
mov [rbp-0x18], rdx
movabs rax, 0x7d6e75665f7369
mov [rbp-0x12], rax
movabs rax, 0x656e6f7a746c63
mov [rbp-0x28], rax
lea rdx, [rbp-0x28]
call strcmp
```

Because the last write (`[rbp-0x28]`) only occupies 7 significant bytes (the immediate is `0x00656e6f7a746c63`), it plants a **null terminator right after 7 bytes**. This has two effects:

1. **The string used for `strcmp` is truncated early** — only the first 7 bytes at `[rbp-0x28]` matter for comparison. Decoded (little-endian), those bytes spell:

   ```
   cltzone
   ```

   This is the actual password the binary checks against user input via `strcmp(input, "cltzone")`.

2. **The bytes written after the null terminator are never touched by `strcmp`**, but they *are* used later — after a successful password check — as the source buffer for the flag `printf`:

   ```asm
   lea rax, [rbp-0x20]
   mov rsi, rax
   lea rdi, "Here is your flag: %s"
   call printf
   ```

   Decoding those overlapping writes (starting at `[rbp-0x20]`) in order:

   | Chunk | Hex (LE decoded) | ASCII |
   |---|---|---|
   | `[rbp-0x20]` | `43 54 46 7b 72 33 76 33` | `CTF{r3v3` |
   | `[rbp-0x18]` (first 6 bytes, before being overwritten) | `72 73 31 6e 67 5f` | `rs1ng_` |
   | `[rbp-0x12]` | `69 73 5f 66 75 6e 7d 00` | `is_fun}\0` |

   Concatenated: `CTF{r3v3rs1ng_is_fun}`

## Dynamic Verification

Running the binary with the recovered password confirms the analysis:

```console
$ echo "cltzone" | ./revclg
Enter the password: Access granted!
Here is your flag: CTF{r3v3rs1ng_is_fun}
```

## Solution Summary

| Item | Value |
|---|---|
| Password | `cltzone` |
| Flag content | `r3v3rs1ng_is_fun` |
| Full flag | `CTF{r3v3rs1ng_is_fun}` |

## Key Takeaway

This challenge demonstrates a simple but effective **anti-static-analysis trick**: overlapping stack writes with an embedded null byte cause the "obvious" hardcoded string (as seen with `strings`) to be split into two independent, differently-terminated substrings — one used for the comparison (`cltzone`), and one used only after the check passes (the actual flag). A naive `strings` dump or a shallow read of the immediates can make the two blend together or mislead the reader about where the real comparison string ends.
