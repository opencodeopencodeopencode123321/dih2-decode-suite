import re
import base64
import binascii
import codecs
import html
import urllib.parse
import quopri


def decode_b64(s):
    s = s.strip()
    if s and re.fullmatch(rb'[A-Za-z0-9+/=\s]*', s.encode('latin-1')):
        return base64.b64decode(s + '=' * (-len(s) % 4))
    raise ValueError


def decode_b64url(s):
    s = s.strip()
    if s and re.fullmatch(rb'[A-Za-z0-9_\-=\s]*', s.encode('latin-1')):
        return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    raise ValueError


def decode_b32(s):
    s = s.strip().upper()
    if s and re.fullmatch(rb'[A-Z2-7=\s]*', s.encode('latin-1')):
        pad = '=' * ((8 - len(s) % 8) % 8)
        return base64.b32decode(s + pad)
    raise ValueError


def decode_hex(s):
    s = re.sub(r'\s', '', s)
    if s and re.fullmatch(rb'[0-9A-Fa-f]*', s.encode('latin-1')):
        return bytes.fromhex(s)
    raise ValueError


def decode_b85(s):
    s = s.strip()
    if len(s) % 5 not in (0, 1):
        raise ValueError
    if re.fullmatch(rb'[0-9A-Za-z!#$%&()*+\-;<=>?@\^_`{|}~]*', s.encode('latin-1')):
        return base64.b85decode(s)
    raise ValueError


def decode_a85(s):
    s = s.strip()
    if s.startswith('<~'):
        s = s[2:]
    if s.endswith('~>'):
        s = s[:-2]
    return base64.a85decode(s)


def decode_url(s):
    return urllib.parse.unquote_to_bytes(s)


def decode_html_entities(s):
    return html.unescape(s).encode('latin-1', 'replace')


def decode_unicode_escapes(s):
    try:
        return s.encode('utf-8').decode('unicode_escape').encode('latin-1')
    except Exception:
        return s.encode('latin-1')


def decode_backslash_x(s):
    try:
        return codecs.decode(s, 'unicode_escape').encode('latin-1')
    except Exception:
        raise ValueError


def decode_binary(s):
    s = re.sub(r'\s', '', s)
    if re.fullmatch(rb'[01]*', s.encode('latin-1')) and len(s) % 8 == 0:
        return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))
    raise ValueError


def decode_octal(s):
    s = re.sub(r'\s', '', s)
    if re.fullmatch(rb'[0-7]*', s.encode('latin-1')) and len(s) % 3 == 0:
        return bytes(int(s[i:i + 3], 8) for i in range(0, len(s), 3))
    raise ValueError


def decode_b58(s):
    s = s.strip()
    if re.fullmatch(rb'[1-9A-HJ-NP-Za-km-z]*', s.encode('latin-1')):
        alpha = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
        n = 0
        for ch in s:
            n = n * 58 + alpha.index(ch)
        body = n.to_bytes((n.bit_length() + 7) // 8, 'big') if n else b''
        return b'\0' * (len(s) - len(s.lstrip('1'))) + body
    raise ValueError


def decode_b36(s):
    s = re.sub(r'\s', '', s).lower()
    if re.fullmatch(rb'[0-9a-z]*', s.encode('latin-1')):
        n = int(s, 36)
        body = n.to_bytes((n.bit_length() + 7) // 8, 'big') if n else b''
        if len(body) % 2:
            body = b'\0' + body
        return body
    raise ValueError


B62_ALPHA = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'


def decode_b62(s):
    s = re.sub(r'\s', '', s)
    if re.fullmatch(rb'[0-9A-Za-z]*', s.encode('latin-1')):
        n = 0
        for ch in s:
            n = n * 62 + B62_ALPHA.index(ch)
        body = n.to_bytes((n.bit_length() + 7) // 8, 'big') if n else b''
        return b'\0' * (len(s) - len(s.lstrip('0'))) + body
    raise ValueError


B45_ALPHA = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'


def decode_b45(s):
    s = s.strip()
    if re.fullmatch(rb'[0-9A-Z $%*+\-./:]*', s.encode('latin-1')):
        vals = [B45_ALPHA.index(c) for c in s]
        out = bytearray()
        i = 0
        n = len(vals)
        while n >= 3:
            v = vals[i] + vals[i + 1] * 45 + vals[i + 2] * 45 * 45
            out.append((v >> 8) & 0xFF)
            out.append(v & 0xFF)
            i += 3
            n -= 3
        if n == 2:
            v = vals[i] + vals[i + 1] * 45
            if v > 255:
                raise ValueError
            out.append(v & 0xFF)
        elif n == 1:
            raise ValueError
        return bytes(out)
    raise ValueError


B91_ALPHA = ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
             "!#$%&()*+,./:;<=>?@[]^_`{|}~\"")


def decode_b91(s):
    s = s.strip()
    if re.fullmatch(rb'[A-Za-z0-9!#$%&()*+,./:;<=>?@\[\]^_`{|}~"]*', s.encode('latin-1')):
        out = bytearray()
        b = 0
        n = 0
        v = -1
        for ch in s:
            c = B91_ALPHA.index(ch)
            if v < 0:
                v = c
            else:
                v += c * 91
                b |= v << n
                n += 13 if (v & 8191) > 88 else 14
                while n > 7:
                    out.append(b & 0xFF)
                    b >>= 8
                    n -= 8
                v = -1
        if v + 1:
            out.append((b | v << n) & 0xFF)
        return bytes(out)
    raise ValueError


Z85_ALPHA = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#'


def decode_z85(s):
    s = re.sub(r'\s', '', s)
    if len(s) % 5:
        raise ValueError
    if re.fullmatch(rb'[0-9a-zA-Z.\-:+=^!/*?&<>()\[\]{}@%$#]*', s.encode('latin-1')):
        out = bytearray()
        for i in range(0, len(s), 5):
            n = 0
            for c in s[i:i + 5]:
                n = n * 85 + Z85_ALPHA.index(c)
            out += n.to_bytes(4, 'big')
        return bytes(out)
    raise ValueError


def decode_uu(s):
    s = s.strip()
    if s.lower().startswith('begin'):
        s = '\n'.join(s.split('\n')[1:])
    if 'end' in s:
        s = s.split('end')[0]
    return binascii.a2b_uu(s)


def decode_qp(s):
    return quopri.decodestring(s.encode('latin-1', 'replace'))


def decode_hexspace(s):
    s = re.sub(r'(?i)0x|[,.;]|\s', '', s)
    if re.fullmatch(rb'[0-9A-Fa-f]*', s.encode('latin-1')) and len(s) % 2 == 0:
        return bytes.fromhex(s)
    raise ValueError


def decode_bin0x(s):
    s = re.sub(r'(?i)0b|[,.;]|\s', '', s)
    if re.fullmatch(rb'[01]*', s.encode('latin-1')) and len(s) % 8 == 0:
        return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))
    raise ValueError


FORMAT_DECODERS = [
    ('b64', decode_b64),
    ('b64url', decode_b64url),
    ('b32', decode_b32),
    ('hex', decode_hex),
    ('b85', decode_b85),
    ('a85', decode_a85),
    ('b58', decode_b58),
    ('b36', decode_b36),
    ('b62', decode_b62),
    ('b45', decode_b45),
    ('b91', decode_b91),
    ('z85', decode_z85),
    ('uu', decode_uu),
    ('qp', decode_qp),
    ('hexsp', decode_hexspace),
    ('bin0x', decode_bin0x),
    ('url', decode_url),
    ('html', decode_html_entities),
    ('unicode', decode_unicode_escapes),
    ('bins', decode_binary),
    ('oct', decode_octal),
]
