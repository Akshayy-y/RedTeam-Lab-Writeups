# Module 6 — Binary Exploration Writeup

## Challenge

A stripped-of-hints, but *not* stripped-of-symbols, 64-bit ELF PIE binary
(`chall`) asks the user to "reverse the flag to find the correct one" and
prompts for a guess.

```
Welcome to the Reversing CTF Challenge!
Your task is to reverse the flag to find the correct one.
Enter your guess for the flag:
```

## Tools Used

- `file`, `strings` — initial triage
- `objdump -d -M intel` — static disassembly of `main` and `reverseString`
- Binary Ninja (equivalent view) — control flow / decompilation confirmation
- `ltrace` — dynamic confirmation of `strcmp`/`strlen`/`scanf` call sequence

## Recon

```
$ file chall
chall: ELF 64-bit LSB pie executable, x86-64, ... dynamically linked,
       not stripped
```

Not stripped, so symbol names (`main`, `reverseString`) are intact — a big
head start.

`strings` reveals interesting rodata:

```
FLAG{A5kH
D8n3F2h1H
2h1C7}
```

These look like fragments of a flag but scrambled/overlapping — a hint that
they're constructed via raw immediate writes rather than one clean string
literal.

## Static Analysis — `main`

```asm
movabs rax, 0x6b35417b47414c46      ; "FLAG{A5k" (little-endian bytes)
movabs rdx, 0x31683246336e3844      ; "D8n3F2h1"
mov    [rbp-0x20], rax
mov    [rbp-0x18], rdx
movabs rax, 0x7d3743316832          ; "2h1C7}\0\0"
mov    [rbp-0x13], rax
```

These three writes land on **overlapping** stack offsets
(`rbp-0x20`, `rbp-0x18`, `rbp-0x13` — note `0x18 - 0x13 = 5`, so the third
write partially overwrites the tail of the second). Simulating the writes
in order reconstructs the final buffer:

```
FLAG{A5kD8n3F2h1C7}
```

This is the **target string** the program compares against.

Then:

```asm
call   __isoc99_scanf      ; reads user input into a buffer ("%20s")
call   reverseString        ; reverses that buffer in place
call   strcmp               ; compares reversed buffer to target
```

## Static Analysis — `reverseString`

Classic in-place two-pointer string reversal:

```c
void reverseString(char *s) {
    int len = strlen(s);
    for (int i = 0, j = len - 1; i < j; i++, j--) {
        char tmp = s[i];
        s[i] = s[j];
        s[j] = tmp;
    }
}
```

## Dynamic Confirmation (ltrace)

```
$ ltrace ./chall
__isoc99_scanf(...)
strlen("<your input>")
strcmp("<reversed input>", "FLAG{A5kD8n3F2h1C7}")
```

Confirms the exact comparison target and call order seen statically.

## Solving

Since `reverseString()` reverses the user's input **before** comparing it
to `FLAG{A5kD8n3F2h1C7}`, the correct input is the target string reversed:

```python
target = "FLAG{A5kD8n3F2h1C7}"
print(target[::-1])
# }7C1h2F3n8Dk5A{GALF
```

## Verification

```
$ echo '}7C1h2F3n8Dk5A{GALF' | ./chall
Welcome to the Reversing CTF Challenge!
Your task is to reverse the flag to find the correct one.
Enter your guess for the flag: Congratulations! You found the correct flag!
```

## Answer

**Input required to pass the check:**
```
}7C1h2F3n8Dk5A{GALF
```

(This is the target string `FLAG{A5kD8n3F2h1C7}` reversed — since the
program reverses your input before comparing it.)
