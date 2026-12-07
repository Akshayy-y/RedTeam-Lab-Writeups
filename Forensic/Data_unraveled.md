# Module 2 — Data Unraveled

**Challenge:** Analyze `capture.pcapng` in Wireshark to uncover hidden information.

**Flag:** `FLAG{Sniff_The_Flag_From_The_Wires}`

---

## Capture Overview

| Property | Value |
|---|---|
| File | `capture.pcapng` |
| Packets | 55 |
| Duration | ~14.7 seconds |
| Capture date | 2023-07-22 |
| Interface | `wlan0` (Linux 6.1.0-kali9) |
| Capture tool | Dumpcap (Wireshark) 4.0.6 |

Protocol breakdown:

```
eth
  arp       17 frames  (background noise — repeated "Who has 192.168.0.14?")
  ip        30 frames
    tcp     24 frames
      tls    5 frames  (TLS Application Data — encrypted, red herring)
      http   3 frames  (the interesting part)
    udp      6 frames
      dns    6 frames
  ipv6       8 frames  (Neighbor Discovery / ICMPv6 — background noise)
```

## Analysis Walkthrough

### 1. Filter out the noise
Most of the capture is irrelevant background traffic:
- Repeated **ARP** requests for `192.168.0.14` (17 frames) — normal LAN chatter, not part of the story.
- **IPv6 Neighbor Discovery / ICMPv6** packets — router/OS housekeeping.
- Two **TLS 1.2 Application Data** exchanges (to `34.149.100.209` and `52.139.250.209`) — these are encrypted and there's no key material in the capture to decrypt them. They're a distraction, not the puzzle.

### 2. Follow the DNS trail
Frames 9–24 show the host `192.168.0.8` resolving:

```
bashupload.com → 116.203.186.178
```

`bashupload.com` is a free anonymous file-upload service — a strong hint that something is about to be uploaded (exfiltrated) over plain HTTP.

### 3. Find the HTTP PUT request
Filtering on `http` reveals the real action, on `tcp.stream` between `192.168.0.8:58710` and `116.203.186.178:80`:

```
PUT /flag.txt HTTP/1.1
```

The PUT body (`http.file_data` field) is transmitted as raw hex bytes:

```
464c41477b536e6966665f5468655f466c61675f46726f6d5f5468655f57697265737d0a
```

### 4. Server response confirms it
The server replies `HTTP/1.1 200 OK` with a plaintext confirmation, including a retrieval command:

```
Uploaded 1 file, 36 bytes

wget http://bashupload.com/oyPhW/flag.txt
```

### 5. Decode the payload
Decoding the hex bytes from the PUT body:

```python
bytes.fromhex("464c41477b536e6966665f5468655f466c61675f46726f6d5f5468655f57697265737d0a").decode()
# -> 'FLAG{Sniff_The_Flag_From_The_Wires}'
```

## Key Takeaway

The "encrypted exchanges" (TLS traffic) were a decoy — there was nothing to decrypt with the given capture. The real secret was hiding in **plaintext HTTP**: an unencrypted file upload (`PUT /flag.txt`) leaking the flag directly in the packet bytes. This mirrors a real-world lesson — HTTP traffic is fully visible to anyone who can sniff the wire, which is exactly why sensitive data (like this flag) should never travel unencrypted.

## Reproduce This Analysis

```bash
# Protocol hierarchy
tshark -r capture.pcapng -q -z io,phs

# List all packets
tshark -r capture.pcapng -n -t ad

# Pull out the HTTP PUT body as hex
tshark -r capture.pcapng -Y "http" -T fields -e frame.number -e http.request.method -e http.file_data

# Decode
python3 -c "print(bytes.fromhex('464c41477b536e6966665f5468655f466c61675f46726f6d5f5468655f57697265737d0a').decode())"
```
