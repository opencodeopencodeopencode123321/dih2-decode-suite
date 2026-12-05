# dih2 / Decode Suite

Small local Python toolkit for encoding/decoding and cipher experiments.

## Contents
- `gov_encrypt.py` — simple GUI for password-based text encryption (AES-GCM + Argon2id, `v1:` format).
- `decode_suite/` — a decode/crack/analysis suite with a GUI launcher.
- `Gov_Encrypt.bat` / `Decode_Suite.bat` — Windows launchers.

## Run
```bash
python gov_encrypt.py
# or
python -m decode_suite
```

## Notes
- Requires Python 3. `gov_encrypt.py` needs the `cryptography` package for encryption/decryption.
- Local GUI tools; no network services.

## Install
```bash
pip install -r requirements.txt
```
