import codecs
import re
import zlib
import gzip
import bz2
import lzma
import io
import zipfile


def TRANSPOSED_INPUTS(s):
    out = []
    alpha_url = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    out.append(('reversed', s[::-1]))
    atb = str.maketrans(alpha_url, alpha_url[::-1])
    out.append(('atbash', s.translate(atb)))
    for k in (13, 47):
        try:
            out.append(('rot%d' % k, codecs.encode(s, 'rot_13') if k == 13 else rot47(s)))
        except Exception:
            pass
    return out


def rot47(s):
    res = []
    for ch in s:
        o = ord(ch)
        if 33 <= o <= 126:
            res.append(chr(33 + ((o - 33 + 47) % 94)))
        else:
            res.append(ch)
    return ''.join(res)


def STRING_CIPHERS(s):
    out = []
    out.append(('reverse', s[::-1]))
    try:
        out.append(('rot13', codecs.encode(s, 'rot_13')))
    except Exception:
        pass
    for k in range(1, 26):
        out.append(('caesar%d' % k, caesar(s, k)))
    out.append(('rot47', rot47(s)))
    out.append(('rot5', rot5(s)))
    out.append(('rot18', rot18(s)))
    alpha_url = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    atb = str.maketrans(alpha_url, alpha_url[::-1])
    out.append(('atbash', s.translate(atb)))
    return out


def rot5(s):
    return ''.join(chr((ord(c) - 48 + 5) % 10 + 48) if '0' <= c <= '9' else c for c in s)


def rot13(s):
    if isinstance(s, bytes):
        try:
            s = s.decode('ascii')
        except Exception:
            return s
    return codecs.encode(s, 'rot_13')


def rot18(s):
    return rot5(rot13(s))


def caesar(s, k):
    res = []
    for ch in s:
        if 'A' <= ch <= 'Z':
            res.append(chr((ord(ch) - 65 + k) % 26 + 65))
        elif 'a' <= ch <= 'z':
            res.append(chr((ord(ch) - 97 + k) % 26 + 97))
        else:
            res.append(ch)
    return ''.join(res)


def vigenere(s, key, alpha, direction=-1):
    if not key or not alpha:
        return s
    key = [c for c in key.lower() if c in alpha]
    if not key:
        return s
    out = []
    ki = 0
    for ch in s:
        if ch in alpha:
            sh = alpha.index(key[ki % len(key)])
            if direction == -1:
                out.append(alpha[(alpha.index(ch) - sh) % len(alpha)])
            else:
                out.append(alpha[(alpha.index(ch) + sh) % len(alpha)])
            ki += 1
        else:
            out.append(ch)
    return ''.join(out)


# Compressors
MAX_DECOMP = 10 * 1024 * 1024  # 10 MB decompression bomb guard


def _feed_bounded(d, b, chunk=64 * 1024):
    out = bytearray()
    pos = 0
    while pos < len(b):
        piece = d.decompress(b[pos:pos + chunk], MAX_DECOMP - len(out) + 1)
        out += piece
        pos += chunk
        if len(out) > MAX_DECOMP:
            raise ValueError('decompressed size exceeds %d bytes' % MAX_DECOMP)
        if getattr(d, 'eof', False):
            break
    out += d.flush()
    if len(out) > MAX_DECOMP:
        raise ValueError('decompressed size exceeds %d bytes' % MAX_DECOMP)
    return bytes(out)


def _read_bounded(f, chunk=64 * 1024):
    out = bytearray()
    while True:
        piece = f.read(chunk)
        if not piece:
            break
        out += piece
        if len(out) > MAX_DECOMP:
            raise ValueError('decompressed size exceeds %d bytes' % MAX_DECOMP)
    return bytes(out)


def zf(b):
    return _feed_bounded(zlib.decompressobj(), b)


def gzf(b):
    with gzip.GzipFile(fileobj=io.BytesIO(b)) as f:
        return _read_bounded(f)


def bz2f(b):
    return _feed_bounded(bz2.BZ2Decompressor(), b)


def lzmaf(b):
    return _feed_bounded(lzma.LZMADecompressor(), b)


def zipf(b):
    z = zipfile.ZipFile(io.BytesIO(b))
    with z.open(z.namelist()[0]) as f:
        return _read_bounded(f)


COMPRESSORS = [('zlib', zf), ('gzip', gzf), ('bz2', bz2f), ('lzma', lzmaf), ('zip', zipf)]


# Byte-level transforms
_BIT_REV = bytes(int('{:08b}'.format(i)[::-1], 2) for i in range(256))


def BYTE_TRANSFORMS(b):
    out = []
    for k in range(1, 256):
        out.append(('xor%d' % k, bytes(x ^ k for x in b)))
    for k in range(1, 256):
        out.append(('add%d' % k, bytes((x + k) % 256 for x in b)))
    for k in range(1, 256):
        out.append(('sub%d' % k, bytes((x - k) % 256 for x in b)))
    out.append(('revbytes', b[::-1]))
    out.append(('nibbleswap', bytes(((x >> 4) | (x << 4)) & 0xFF for x in b)))
    out.append(('bitreverse', b.translate(_BIT_REV)))
    for r in (1, 2, 3, 4, 5, 6, 7):
        out.append(('rotl%d' % r, bytes(((x << r) | (x >> (8 - r))) & 0xFF for x in b)))
        out.append(('rotr%d' % r, bytes(((x >> r) | (x << (8 - r))) & 0xFF for x in b)))
    return out


# Morse
MORSE = {
    '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F',
    '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L',
    '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R',
    '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X',
    '-.--': 'Y', '--..': 'Z', '.----': '1', '..---': '2', '...--': '3',
    '....-': '4', '.....': '5', '-....': '6', '--...': '7', '---..': '8',
    '----.': '9', '-----': '0', '.-.-.-': '.', '--..--': ',', '..--..': '?',
    '-....-': '-', '.----.': "'", '-..-.': '/', '...-..-': '$', '.-..-.': '"',
}


def morse_decode(s):
    s = s.strip().replace('|', '  ').replace('/', '  ')
    if not s:
        return None
    words = re.split(r'\s{2,}', s)
    res = []
    for w in words:
        letters = [MORSE.get(x) for x in w.split()]
        if not all(letters):
            return None
        res.append(''.join(letters))
    return ' '.join(res)
