# Module 9 — Steghide CTF Writeup

## Challenge
An image (`mrrobot.jpeg`) was provided along with a steganography password: `Fs0ciety`. The goal was to extract data hidden inside the image using [Steghide](http://steghide.sourceforge.net/).

## Tools Used
- `steghide` (v0.5.1)

## Steps

1. **Install Steghide** (not present by default on the system):
   ```bash
   apt-get update
   apt-get install -y steghide
   ```

2. **Inspect the image** to confirm the file type:
   ```bash
   file mrrobot.jpeg
   ```
   Output: `JPEG image data, JFIF standard 1.01, ..., 259x194, components 3`

3. **Extract the hidden data** using the provided passphrase:
   ```bash
   steghide extract -sf mrrobot.jpeg -p "Fs0ciety"
   ```
   Output:
   ```
   wrote extracted data to "flag.txt".
   ```

4. **View the extracted file**:
   ```bash
   cat flag.txt
   ```

## Result

```
FLAG{St3g4n0gr@phy_R3veals_S3crets}
```

## Notes
- Steghide embeds data in JPEG, BMP, WAV, and AU files using a passphrase-derived key, making brute-force extraction infeasible without the correct password.
- Always verify file type with `file` before attempting extraction, since Steghide only supports specific formats.
