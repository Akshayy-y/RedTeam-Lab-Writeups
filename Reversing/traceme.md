# Traceme — CTF Writeup

## Challenge

We're given `trace.txt`, a Python execution trace (produced via `sys.settrace`/`trace` module output style: `--- modulename: X, funcname: Y` and `file.py(line): source`) for a program `chal.py` that reads a password and validates it. The original `chal.py` source is *not* provided — only the trace. Goal: reconstruct the password (== flag) purely from the trace.

## Step 1 — Understand the program structure from the trace

The trace reveals the function signatures as they're first defined:

```
chal.py(3): password = input("Enter password: ")
chal.py(7): def check1(p):
chal.py(10): def check2(password, l, c):
chal.py(16): def bye():
chal.py(20): def success():
chal.py(23): def main():
```

And inside `main()`:

```
chal.py(24):     for p in password:
chal.py(25):         if not check1(p):
```

`check1` body is shown when it actually executes:

```
chal.py(8):     return ord(p) <= 0x7f and ord(p) >= 0x10
```

This runs once per character in the password — just a "printable ASCII" sanity check, not useful for recovering values, but it tells us the loop iterates once per character (so we can count password length from how many times this block appears).

After the `check1` loop finishes, `main()` moves on to a sequence of `check2` calls:

```
chal.py(27):     if not check2(password, [0, 7, 15], "c"):
chal.py(29):     if not check2(password, [1, 4], "t"):
chal.py(31):     if not check2(password, [2], "f"):
...
```

`check2`'s body:

```
chal.py(11):     for i in l:
chal.py(12):         if password[i] != c:
...
chal.py(14):     return True
```

So `check2(password, l, c)` just checks that `password[i] == c` for every index `i` in list `l`. Since the trace shows `check2` returning `True` (reaching line 14) for **every** call, we know each of these index/char constraints held true in the real, successful run — i.e. every listed index in `l` really does contain the character `c` in the actual password.

## Step 2 — Extract every (index → char) constraint

Reading every `check2(password, [...], "X")` call out of the trace in order gives a complete character map (each call fully covers a set of indices, and together they cover indices `0..36`, i.e. a 37-character password):

| Indices | Char |
|---|---|
| 0, 7, 15 | `c` |
| 1, 4 | `t` |
| 2 | `f` |
| 3 | `{` |
| 5 | `r` |
| 6, 27, 30 | `4` |
| 8, 18, 23 | `!` |
| 9, 35 | `n` |
| 10 | `g` |
| 11, 21, 26, 28, 32 | `_` |
| 12, 14, 25 | `3` |
| 13 | `x` |
| 16 | `u` |
| 17 | `7` |
| 19 | `0` |
| 20 | `N` |
| 22 | `l` |
| 24 | `k` |
| 29, 33 | `m` |
| 31 | `D` |
| 34 | `a` |
| 36 | `}` |

## Step 3 — Reassemble the password by index

Filling indices `0`–`36` in order from the table above:

```
 0:c  1:t  2:f  3:{  4:t  5:r  6:4  7:c  8:!  9:n 10:g 11:_ 12:3
13:x 14:3 15:c 16:u 17:7 18:! 19:0 20:N 21:_ 22:l 23:! 24:k 25:3
26:_ 27:4 28:_ 29:m 30:4 31:D 32:_ 33:m 34:a 35:n 36:}
```

Concatenating:

```
ctf{tr4c!ng_3x3cu7!0N_l!k3_4_m4D_man}
```

## Step 4 — Confirm with the trace's success output

The trace ends with:

```
chal.py(71):     success()
chal.py(21):     print("Successfull, your password is your flag")
Successfull, your password is your flag
```

confirming this was the winning input — i.e. the password *is* the flag, exactly as reconstructed.

## Flag

```
ctf{tr4c!ng_3x3cu7!0N_l!k3_4_m4D_man}
```

(Reads as "tracing execution like a mad man" — fitting for a challenge solved purely from an execution trace.)
