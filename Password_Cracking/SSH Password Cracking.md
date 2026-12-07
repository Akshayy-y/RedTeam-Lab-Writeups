# SSH Password Cracking — CTF Writeup

**Category:** Password Cracking
**Points:** 200
**Flag:** `ctf{cracking_ssh_k3ys_f0r_fun_and_pr0fit}`

## Challenge Description

> An SSH server is waiting, but the password has been forgotten. Fortunately, you have been provided with enough information to recover it. Use the supplied files to identify the correct credentials and authenticate to the SSH service. Brute force alone won't help—choose the right approach and let your tools do the work.

**Provided files:**
- `id_ecdsa` — an encrypted OpenSSH private key
- `username.txt` — contains the SSH username (`ctf`)

**Target:** `ctf-akshay-ssh-password-cracking-<instance-id>.challenges.pentestgarage.com:32168`

## Approach

The private key is protected by a passphrase (AES-256-CBC, bcrypt-pbkdf KDF). Rather than brute-forcing the SSH login directly, the correct approach is to crack the **key's passphrase offline**, then use the decrypted key to authenticate normally.

### 1. Extract the hash from the private key

Used `ssh2john.py` (from John the Ripper "jumbo" tooling) to convert the OpenSSH private key into a crackable hash format:

```bash
python3 ssh2john.py id_ecdsa > id_ecdsa.hash
```

This produces a `$sshng$...` formatted hash John can work with.

### 2. Build John the Ripper (jumbo)

The stock `john` package doesn't support the `sshng` (bcrypt-pbkdf) format used by newer OpenSSH keys, so John the Ripper **jumbo** (bleeding-edge branch) was built from source:

```bash
git clone --depth 1 -b bleeding-jumbo https://github.com/openwall/john.git
cd john/src
./configure
make -sj1
```

### 3. Crack the passphrase

Ran the jumbo build against a wordlist:

```bash
./john/run/john --wordlist=/usr/share/john/password.lst id_ecdsa.hash
./john/run/john --show id_ecdsa.hash
```

Result:

```
id_ecdsa:blink182
```

The key's passphrase is **`blink182`**.

### 4. Verify the key decrypts

Confirmed the passphrase actually unlocks the key before attempting a live login (e.g. via `paramiko`):

```python
import paramiko
from io import StringIO

with open("id_ecdsa") as f:
    data = f.read()

key = paramiko.ECDSAKey.from_private_key(StringIO(data), password="blink182")
print("Key loaded OK, fingerprint:", key.get_fingerprint().hex())
```

### 5. Authenticate over SSH

```bash
chmod 600 id_ecdsa
ssh -i id_ecdsa -p 32168 ctf@<target-host>
```

When prompted:

```
Enter passphrase for key 'id_ecdsa': blink182
```

This logs in as the `ctf` user.

### 6. Retrieve the flag

```bash
ls
cat flag
```

```
ctf{cracking_ssh_k3ys_f0r_fun_and_pr0fit}
```

## Key Takeaways

- **Don't brute-force the SSH service directly** — encrypted private keys should be cracked *offline* with `ssh2john.py` + John the Ripper (or hashcat), which is dramatically faster than online login attempts and won't trip lockouts/rate limits.
- The stock Debian/Ubuntu `john` package doesn't support the newer OpenSSH `bcrypt-pbkdf` key format (`$sshng$...` with KDF id `2`) — you need **John the Ripper jumbo**, built from the `bleeding-jumbo` branch.
- Always double-check the exact `ssh user@host` syntax — a missing `user@` silently falls back to your local username and leads to confusing auth failures.
- If a challenge instance is restarted, all provided credentials/keys are regenerated — re-download the challenge files and re-run the cracking process against the new key.

## Tools Used

| Tool | Purpose |
|---|---|
| `ssh2john.py` | Convert OpenSSH private key to a John-crackable hash |
| John the Ripper (jumbo) | Offline dictionary attack on the key passphrase |
| `paramiko` (Python) | Verify the cracked passphrase decrypts the key |
| `ssh` (OpenSSH client) | Authenticate to the target using the decrypted key |
