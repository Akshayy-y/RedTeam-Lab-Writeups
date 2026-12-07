# Secrets Unveiled — Module 1 Writeup

**Category:** Ethical Hacking Jr — Port to Banner
**Target:** `172.31.13.45`
**Flag:** `FLAG{LetTheHackingBegin}`

## Challenge Summary

A two-phase challenge combining port scanning and banner grabbing:

1. **Phase 1** — Use Nmap to scan the target and locate the port hiding the clue.
2. **Phase 2** — Use Netcat to connect to that port and grab the banner containing the flag.

## Steps Taken

### 1. Full Port Scan

```bash
nmap -sV -p- -T4 172.31.13.45
```

Scanned all 65535 TCP ports with service/version detection. The scan revealed a large mix of open ports, mostly Kubernetes-related infrastructure (SSH, Golang `net/http` servers, and nginx ingress controllers).

One port stood out: **32031/tcp**, listed as `open unknown` — Nmap couldn't identify the service, but its version-detection fingerprint (`SF-Port32031-TCP`) captured the raw response text, which contained a readable flag.

### 2. Banner Grab with Netcat

```bash
nc -nv 172.31.13.45 32031
```

Output:

```
(UNKNOWN) [172.31.13.45] 32031 (?) open
FLAG{LetTheHackingBegin} Continue to look for any website access points
```

**Flag captured:** `FLAG{LetTheHackingBegin}`

### 3. Follow-up Investigation (Dead Ends)

The banner text hinted at "website access points," so the following were explored but did **not** lead to additional content for this module:

- `curl` against nginx ports `30480` (SSL) and `31706` — both returned default `404 Not Found` (stock nginx page)
- `gobuster` directory brute-force against both ports using `dirb/common.txt` — no hits
- Host-header fuzzing (`challenge.local`, `app.local`, `web.local`) — no change
- TLS certificate inspection on port `30480` confirmed it was the **default Kubernetes ingress controller fake certificate** (`CN=Kubernetes Ingress Controller Fake Certificate`), indicating no application was routed to that ingress yet

These ports are likely relevant to a **later module** rather than this one — the flag for Module 1 was self-contained in the port 32031 banner.

## Tools Used

| Tool | Purpose |
|------|---------|
| `nmap` | Port scanning, service/version fingerprinting |
| `nc` (Netcat) | Manual banner grabbing / raw TCP interaction |
| `curl` | HTTP probing of web-facing ports |
| `gobuster` | Directory brute-forcing |
| `openssl s_client` | TLS certificate inspection |

## Result

✅ **Module 1 Complete**
**Flag:** `FLAG{LetTheHackingBegin}`
