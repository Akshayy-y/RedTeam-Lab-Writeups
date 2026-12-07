# Module 18 — Foremost Quest

A digital forensics CTF challenge that uses `foremost` to carve a hidden file out of an image.

## Challenge

The only file provided is `chall.jpeg` — a picture of a treasure chest. Nothing in the
image itself looks suspicious, but the challenge hints that files can be hidden and
extracted using `foremost`.

## Vulnerability / Trick

A ZIP archive was appended directly after the end of the JPEG's binary data. Because ZIP
files store their file index (the "central directory") at the *end* of the archive rather
than the beginning, you can concatenate arbitrary data after a valid JPEG and most image
viewers will render the picture fine while completely ignoring the extra bytes tacked on
after it. This is a classic file-carving / steganography technique.

## Tools Used

- [`foremost`](https://foremost.sourceforge.net/) — a forensic file-carving tool that scans
  raw data for known file signatures (headers/footers) and extracts embedded files.
- `unzip`

## Steps to Reproduce

1. **Install foremost** (if not already installed):
   ```bash
   sudo apt-get install foremost
   ```

2. **Run foremost against the JPEG:**
   ```bash
   foremost -i chall.jpeg -o output
   ```

3. **Check the audit log** to see what was carved:
   ```bash
   cat output/audit.txt
   ```
   Output:
   ```
   Num   Name (bs=512)      Size    File Offset   Comment
   0:    00000000.jpg       181 KB           0
   1:    00000363.zip       192 B       186081

   2 FILES EXTRACTED
   jpg:= 1
   zip:= 1
   ```

   This confirms two files were embedded in `chall.jpeg`:
   - `00000000.jpg` — the original treasure chest image (offset 0)
   - `00000363.zip` — a small ZIP archive appended after the JPEG ends (offset 186081)

4. **Extract the carved ZIP:**
   ```bash
   cd output/zip
   unzip 00000363.zip
   ```

5. **Read the flag:**
   ```bash
   cat flag.txt
   ```

## Flag

```
FLAG{Secret_Map_St3gH1d3}
```

## Takeaway

Always inspect files for trailing/appended data when a challenge hints at hidden content.
Tools like `foremost`, `binwalk`, or a manual `strings` / hex-dump pass on the tail of a
file are quick ways to spot file signatures (like ZIP's `PK\x03\x04` header) buried inside
another file.
