"""Optional-dependency shims.

Every optional symbol is always importable: when its backing library is
absent the name is bound to ``None`` and the matching ``HAVE_*`` flag is
``False``. Callers guard on the flag instead of relying on ImportError, so
``from ._compat import AESGCM`` can never blow up at import time.
"""

np = None
HAVE_NP = False
try:
    import numpy as np
    HAVE_NP = True
except (ImportError, ModuleNotFoundError):
    np = None
    HAVE_NP = False

# --- cryptography ---------------------------------------------------------
AESGCM = AESCCM = AESOCB3 = AESSIV = AESGCMSIV = ChaCha20Poly1305 = None
Argon2id = Scrypt = HKDF = PBKDF2HMAC = hashes = InvalidTag = None
HAVE_CRYPTO = False
try:
    from cryptography.hazmat.primitives.ciphers.aead import (
        AESGCM, AESCCM, AESOCB3, AESSIV, AESGCMSIV, ChaCha20Poly1305,
    )
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidTag
    HAVE_CRYPTO = True
except (ImportError, ModuleNotFoundError):
    HAVE_CRYPTO = False

# --- pycryptodome ---------------------------------------------------------
PYAES = unpad = Counter = ChaCha20 = Salsa20 = Blowfish = ARC4 = DES3 = CAST = None
HAVE_PYD = False
try:
    from Crypto.Cipher import AES as PYAES, ChaCha20, Salsa20, Blowfish, ARC4, DES3, CAST
    from Crypto.Util.Padding import unpad
    from Crypto.Util import Counter
    HAVE_PYD = True
except (ImportError, ModuleNotFoundError):
    HAVE_PYD = False
