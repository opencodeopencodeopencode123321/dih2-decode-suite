import base64
import os
import sys
import tkinter as tk
from tkinter import ttk, messagebox

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    HAVE_CRYPTO = True
except (ImportError, ModuleNotFoundError):
    InvalidTag = None
    AESGCM = None
    Argon2id = None
    HAVE_CRYPTO = False

# --- wire format ----------------------------------------------------------
# v1: base64url( salt16 | nonce12 | AES-GCM(ciphertext+tag) )
# Both the KDF parameters and the field layout are part of the format and
# MUST stay byte-identical or previously encoded messages stop decoding.
PREFIX = "v1:"
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32
ARGON2_ITERATIONS = 1
ARGON2_LANES = 3
ARGON2_MEMORY_KIB = 64 * 1024


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = Argon2id(salt, KEY_LEN, ARGON2_ITERATIONS, ARGON2_LANES, ARGON2_MEMORY_KIB)
    return kdf.derive(password.encode("utf-8"))


def encode_text(text: str, password: str) -> str:
    if not HAVE_CRYPTO:
        raise ValueError("The 'cryptography' package is required.")
    if not password:
        raise ValueError("Enter a password first.")
    if not text:
        raise ValueError("Enter a message first.")
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, text.encode("utf-8"), None)
    payload = base64.urlsafe_b64encode(salt + nonce + ciphertext)
    return PREFIX + payload.decode("ascii")


def decode_text(data: str, password: str) -> str:
    if not HAVE_CRYPTO:
        raise ValueError("The 'cryptography' package is required.")
    if not password:
        raise ValueError("Enter a password first.")
    try:
        text = data.strip()
        if not text.startswith(PREFIX):
            raise ValueError
        blob = base64.urlsafe_b64decode(text[len(PREFIX):] + "=" * (-len(text[len(PREFIX):]) % 4))
    except Exception as exc:
        raise ValueError("That doesn't look like an encoded message.") from exc
    if len(blob) < SALT_LEN + NONCE_LEN + 16:
        raise ValueError("That doesn't look like an encoded message.")
    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN:SALT_LEN + NONCE_LEN]
    ciphertext = blob[SALT_LEN + NONCE_LEN:]
    key = derive_key(password, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise ValueError("Wrong password or corrupted message.") from exc
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Decoded, but the message is not valid text.") from exc


class App:
    def __init__(self, root):
        self.root = root
        root.title("Gov Encrypt")
        root.minsize(460, 260)

        frame = ttk.Frame(root, padding=12)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="Password (the key):").pack(anchor="w")
        self.password = ttk.Entry(frame, show="*")
        self.password.pack(fill="x", pady=(2, 10))

        ttk.Label(frame, text="Message:").pack(anchor="w")
        self.text = tk.Text(frame, wrap="word", font=("Consolas", 11),
                            width=60, height=3)
        self.text.pack(fill="x", pady=(2, 15))
        self.text.bind("<<Modified>>", self._autosize)

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(0, 8))
        tk.Button(buttons, text="Encode", command=self.do_encode,
                  font=("Segoe UI", 11, "bold"), width=12).pack(side="left", padx=(0, 8))
        tk.Button(buttons, text="Decode", command=self.do_decode,
                  font=("Segoe UI", 11, "bold"), width=12).pack(side="left")
        ttk.Separator(buttons, orient="vertical").pack(side="left", fill="y", padx=12)
        tk.Button(buttons, text="Copy", command=self.do_copy,
                  font=("Segoe UI", 10), width=8).pack(side="left", padx=(0, 8))
        tk.Button(buttons, text="Paste", command=self.do_paste,
                  font=("Segoe UI", 10), width=8).pack(side="left", padx=(0, 8))
        tk.Button(buttons, text="Clear", command=self.do_clear,
                  font=("Segoe UI", 10), width=8).pack(side="left")

        self.status = ttk.Label(frame, foreground="#2a7f2a")
        self.status.pack(anchor="w", pady=(8, 0))

        # shortcuts: Ctrl+Enter = Encode, Ctrl+Shift+Enter = Decode, Esc = Clear
        root.bind("<Control-Return>", lambda e: (self.do_encode(), "break")[1])
        root.bind("<Control-Shift-Return>", lambda e: (self.do_decode(), "break")[1])
        root.bind("<Escape>", lambda e: self.do_clear())
        self.password.focus_set()

    def do_copy(self):
        text = self.text.get("1.0", "end").strip()
        if not text:
            self._set_status("Nothing to copy.", error=True)
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._set_status("Copied to clipboard.", error=False)

    def do_paste(self):
        try:
            text = self.root.clipboard_get()
        except tk.TclError:
            self._set_status("Clipboard is empty.", error=True)
            return
        self.text.delete("1.0", "end")
        self.text.insert("1.0", text.strip())
        self._autosize()
        self._set_status("Pasted.", error=False)

    def do_clear(self):
        self.text.delete("1.0", "end")
        self.password.delete(0, "end")
        self._set_status("Cleared.", error=False)
        self.password.focus_set()

    def _autosize(self, event=None):
        if not self.text.edit_modified():
            return
        self.text.edit_modified(False)
        try:
            display = self.text.count("1.0", "end-1c", "displaylines")[0]
        except (TypeError, tk.TclError):
            display = int(self.text.index("end-1c").split(".")[0])
        height = max(3, min(display, 20))
        if height != int(self.text.cget("height")):
            self.text.configure(height=height)

    def _run(self, action, label):
        password = self.password.get()
        text = self.text.get("1.0", "end").strip()
        try:
            result = action(text, password)
        except ValueError as exc:
            self._set_status(str(exc), error=True)
            return
        self.text.delete("1.0", "end")
        self.text.insert("1.0", result)
        self._set_status("%s: %d chars." % (label, len(result)), error=False)

    def do_encode(self):
        self._run(encode_text, "Encoded")

    def do_decode(self):
        self._run(decode_text, "Decoded")

    def _set_status(self, msg, error):
        self.status.config(text=msg, foreground="#c62828" if error else "#2a7f2a")


def _selftest():
    msg = "the quick brown fox jumps over the lazy dog"
    try:
        encode_text(msg, "")
    except ValueError as exc:
        if "password" not in str(exc).lower():
            print("FAIL: empty password not rejected:", exc)
            return 1
    else:
        print("FAIL: empty password accepted")
        return 1
    enc = encode_text(msg, "hunter2")
    if not enc.startswith(PREFIX):
        print("FAIL: bad prefix")
        return 1
    if decode_text(enc, "hunter2") != msg:
        print("FAIL: round-trip mismatch")
        return 1
    try:
        decode_text(enc, "wrong")
    except ValueError:
        pass
    else:
        print("FAIL: wrong password accepted")
        return 1
    print("gov_encrypt selftest OK")
    return 0


def main():
    if "--selftest" in sys.argv:
        raise SystemExit(_selftest())
    if not HAVE_CRYPTO:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(
            "Gov Encrypt",
            "Missing dependency: the 'cryptography' package.\n\n"
            "Install it with:\n    pip install cryptography")
        return
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    root = tk.Tk()
    App(root)
    root.update_idletasks()
    w, h = root.winfo_width(), root.winfo_height()
    x = max(0, (root.winfo_screenwidth() - w) // 2)
    y = max(0, (root.winfo_screenheight() - h) // 3)
    root.geometry(f"{w}x{h}+{x}+{y}")
    root.mainloop()


if __name__ == "__main__":
    main()
