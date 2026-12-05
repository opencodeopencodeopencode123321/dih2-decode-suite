"""Hash identification + magic decode chain.

identify_hash(): heuristically classify an unknown hex/base64 string as a
probable hash type by length.
magic_chain(): greedily apply single-step decoders (base64/hex/rot13/...) and
follow the path until the plaintext score spikes above a threshold - the
CTF-style "decode until it makes sense" chain.
"""
import base64
import bz2
import gzip
import lzma
import re
import zlib

from .scoring import score_bytes
from . import ciphers
from . import formats

HEX_RE = re.compile(r'^[0-9A-Fa-f]{8,}$')
B64_RE = re.compile(r'^[A-Za-z0-9+/]+={0,2}$')
B64URL_RE = re.compile(r'^[A-Za-z0-9_-]+={0,2}$')

HEX_HASHES = {
    8: 'CRC-32 / crypt(3) DES / random 32-bit hex',
    16: 'MD5 (also NTLM / MD4 / MySQL32-bit)',
    32: 'MD5',
    40: 'SHA-1 (also RIPEMD-160 / HMAC variants)',
    56: 'SHA-224 / SHA3-224',
    64: 'SHA-256 / SHA3-256 / BLAKE2s',
    96: 'SHA-384 / SHA3-384',
    128: 'SHA-512 / SHA3-512 / BLAKE2b',
}
BYTE_HASHES = {
    16: 'MD5 (also NTLM)',
    20: 'SHA-1 / RIPEMD-160',
    28: 'SHA-224',
    32: 'SHA-256 / SHA3-256',
    48: 'SHA-384 / SHA3-384',
    64: 'SHA-512 / SHA3-512',
}

_PREFIXES = ('v1:', 'enc:v1:', 'ctf:v1:', '0x')


def _strip_prefix(s):
    for p in _PREFIXES:
        if s.startswith(p):
            return s[len(p):]
    return s


def identify_hash(s):
    """Classify a string as a probable hash by length + charset.
    Returns a list of human-readable hint strings."""
    st = _strip_prefix(s.strip())
    out = []
    if not st:
        return out
    if HEX_RE.match(st):
        n = len(st)
        if n in HEX_HASHES:
            out.append('possible %s (hex %d chars)' % (HEX_HASHES[n], n))
        else:
            out.append('pure hex, %d chars (not a standard hash length)' % n)
        return out
    for pat, name, urlsafe in ((B64_RE, 'base64', False),
                               (B64URL_RE, 'base64url', True)):
        if not pat.match(st):
            continue
        padded = st + '=' * (-len(st) % 4)
        try:
            dec = (base64.urlsafe_b64decode if urlsafe else base64.b64decode)(padded)
        except Exception:
            continue
        n = len(dec)
        if n in BYTE_HASHES:
            out.append('possible %s (%s, %d bytes)' % (BYTE_HASHES[n], name, n))
        elif n >= 8:
            out.append('%s decodes to %d bytes (not a standard hash length)' % (name, n))
        return out
    return out


def _as_bytes(x):
    return x if isinstance(x, bytes) else x.encode('utf-8')


def _steps():
    """Ordered single-step decoders: fn takes bytes -> bytes (or raises)."""
    def txt(fn):
        def f(b):
            return _as_bytes(fn(b.decode('ascii')))
        return f

    steps = [
        ('base64', txt(formats.decode_b64)),
        ('base64url', txt(formats.decode_b64url)),
        ('hex', txt(formats.decode_hex)),
        ('base32', txt(formats.decode_b32)),
        ('rot13', txt(ciphers.rot13)),
        ('url', txt(formats.decode_url)),
        ('ascii85', txt(formats.decode_a85)),
        ('base85', txt(formats.decode_b85)),
        ('base58', txt(formats.decode_b58)),
        ('base62', txt(formats.decode_b62)),
        ('base91', txt(formats.decode_b91)),
        ('base45', txt(formats.decode_b45)),
        ('z85', txt(formats.decode_z85)),
        ('bin', txt(formats.decode_binary)),
        ('octal', txt(formats.decode_octal)),
        ('qp', txt(lambda s: formats.decode_qp(s) if _looks_qp(s) else (_ for _ in ()).throw(ValueError('not qp')))),
        ('zlib', lambda b: zlib.decompress(b)),
        ('gzip', lambda b: gzip.decompress(b)),
        ('bzip2', lambda b: bz2.decompress(b)),
        ('lzma', lambda b: lzma.decompress(b)),
    ]
    return steps


def _looks_qp(t):
    """True only if t shows real quoted-printable signatures. This stops the
    qp step from stealing base64 input (whose trailing '=' padding it would
    otherwise happily strip)."""
    if re.search(r'=[0-9A-Fa-f]{2}', t):
        return True
    if re.search(r'=\s', t):
        return True
    if any(ord(c) > 126 or (ord(c) < 32 and c not in '\n\r\t') for c in t):
        return True
    return False


def magic_chain(b, max_steps=8, spike=50.0, max_input=20000):
    """Greedy nested decode. Repeatedly apply the single step whose output
    scores highest; stop when the score spikes above `spike` or nothing
    improves. Returns (path, final_bytes). path[0] is the first step taken."""
    if not b or len(b) > max_input:
        return [], b
    cur = _as_bytes(b)
    steps = [s for s in _steps() if s[0] != 'rot13']
    path = []
    seen = {cur}
    for _ in range(max_steps):
        cur_sc = score_bytes(cur)
        if cur_sc >= spike:
            break
        best = None
        best_sc = -1.0
        # rot13 is an involution (rot13(rot13(x)) == x) so it would oscillate
        # forever. Only accept it when it clearly unlocks text: it either
        # reaches the spike or jumps the score by a wide margin.
        try:
            r13 = ciphers.rot13(cur.decode('ascii'))
            r13b = r13.encode('ascii')
            if r13b != cur and r13b not in seen:
                rsc = score_bytes(r13b)
                if rsc >= spike or rsc >= cur_sc + 20:
                    if rsc > best_sc:
                        best = ('rot13', r13b)
                        best_sc = rsc
        except Exception:
            pass
        for name, fn in steps:
            try:
                out = fn(cur)
            except Exception:
                continue
            if not out or out == cur or out in seen:
                continue
            sc = score_bytes(out)
            if sc > best_sc:
                best = (name, out)
                best_sc = sc
        if best is None:
            break
        # Allow genuinely degrading steps (e.g. base64 -> compressed bytes)
        # only while the current text is still clearly "not readable". Once
        # the text is decent, stop rather than keep taking worse steps.
        if best_sc < cur_sc and cur_sc >= spike * 0.8:
            break
        path.append(best[0])
        cur = best[1]
        seen.add(cur)
    return path, cur
