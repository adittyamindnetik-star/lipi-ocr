<p align="center"><img src="assets/mindnetik-logo.png" alt="Mindnetik" width="220"></p>

# Lipi OCR

Bangla (বাংলা) and English text recognition for photos, scans and PDFs — a Mindnetik product.
The whole app is one file, `index.html`.

## Features

- **Sign-in required.** No public sign-up. A built-in administrator account plus staff accounts that admins create.
- **Scan workspace.** Drag and drop, file picker, phone camera, paste (Ctrl+V), multi-page PDFs, batch queue.
- **Image clean-up.** Automatic straightening, fine-angle slider, crop, rotate, contrast, brightness, black-and-white, sharpen, invert.
- **Two engines.**
  - *Standard* — Tesseract running in the browser (needs the language files in `models/`).
  - *Precision AI* — available when the app runs as a claude.ai artifact.
  - *Smart* — Standard first; pages below a confidence threshold are re-read by Precision AI.
- **Review tools.** Word boxes coloured by confidence, click a word to jump to it, text tools (Bangla ↔ English digits, join lines, tidy spaces, Unicode fix).
- **Export.** Copy, `.txt`, `.md`, `.json`.
- **My documents.** Saved scans with full-resolution page images, search, reopen and re-read.
- **Admin panel.** Overview dashboard, all documents, users and access (add, reset password, change role, suspend, delete), app settings (default engine and language, Smart threshold, batch limit, auto-sign-out, auto-corrections, notice banner, language-file installer, engine health check).

## Sign-in

| Account | Username | Notes |
|---|---|---|
| Built-in admin | `mindnetik` | Password is set in `index.html` as a salted PBKDF2-SHA256 hash (`BUILTIN` constant). It cannot be changed from inside the app. |
| Staff | their email | Created by an admin with a temporary password; they set their own on first sign-in. |

Security behaviour: 5 wrong attempts lock sign-in for 10 minutes; "Keep me signed in" lasts 7 days, otherwise the session ends with the tab (max 12 h); automatic sign-out after inactivity (default 30 min, set in App settings); suspending, deleting or resetting a user signs them out.

### Changing the built-in password

Generate a new salt and hash and replace `salt` and `hash` in the `BUILTIN` constant:

```bash
python3 -c "import hashlib,os,base64;p=input('New password: ').encode();s=os.urandom(16);print('salt:',base64.b64encode(s).decode());print('hash:',base64.b64encode(hashlib.pbkdf2_hmac('sha256',p,s,210000,32)).decode())"
```

## Language files (Standard engine)

The Standard engine looks for its language files in this order:

1. a copy already saved in the browser,
2. `models/<code>.b64.txt` next to `index.html` (base64 of a `.traineddata` file),
3. files an admin installed from **Admin → App settings → Install language files** (claude.ai only),
4. the internet (only when self-hosted).

`models/ben.b64.txt` (Bangla) and `models/eng.b64.txt` (English) are included. To replace one, for example with the larger
[tessdata_best](https://github.com/tesseract-ocr/tessdata_best) Bangla model, run:

```bash
base64 -w 0 ben.traineddata > models/ben.b64.txt
```

## Running it

- **claude.ai artifact.** Accounts, documents and settings are stored in the artifact's shared database; images in its asset store.
- **Self-hosted.** Serve the folder over **https** (any static host, e.g. GitHub Pages or Netlify). Without a server, accounts and documents are kept in each browser's local storage only.

> **Important:** sign-in checks run in the browser. For real client data on your own hosting, move accounts, password checks and document storage to a server.

## Files

```
index.html               the app
models/ben.b64.txt       Bangla language file for the Standard engine
models/eng.b64.txt       English language file for the Standard engine
assets/mindnetik-logo.*  brand logo
```

© Mindnetik
