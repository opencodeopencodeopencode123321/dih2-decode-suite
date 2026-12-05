import base64
import hashlib
import hmac

from ._compat import HAVE_CRYPTO, Argon2id, Scrypt, HKDF, PBKDF2HMAC, hashes


def _digest(name, data):
    """hashlib digest that still works on FIPS-restricted builds, where the
    legacy algorithms (md5/sha1) need usedforsecurity=False."""
    fn = getattr(hashlib, name)
    try:
        return fn(data, usedforsecurity=False).digest()
    except TypeError:
        return fn(data).digest()


def md5(b):
    return _digest('md5', b)


def sha1(b):
    return _digest('sha1', b)


def sha256(b):
    return hashlib.sha256(b).digest()


def hhex(b):
    return hashlib.sha256(b).hexdigest().encode()


def b64hex(b):
    return base64.b64encode(hashlib.sha256(b).digest())


def b64urlhash(b):
    return base64.urlsafe_b64encode(hashlib.sha256(b).digest())


def make_keys(pw, salt=b''):
    pw = pw.encode('utf-8') if isinstance(pw, str) else pw
    salt = salt if isinstance(salt, bytes) else b''
    keys = {}
    keys['sha256'] = sha256(pw)
    keys['md5'] = md5(pw).digest()
    keys['sha1'] = sha1(pw).digest()
    keys['sha512_32'] = hashlib.sha512(pw).digest()[:32]
    keys['sha256x2'] = sha256(sha256(pw))
    keys['sha256_16'] = sha256(pw)[:16]
    keys['sha1_16'] = sha1(pw).digest()[:16]
    keys['sha1_24'] = sha1(pw).digest()[:24]
    keys['sha256_hex_ascii'] = hhex(pw)[:32]
    keys['sha256_b64_ascii'] = b64hex(pw)[:32]
    keys['sha256_b64url_ascii'] = b64urlhash(pw)[:32]
    keys['pw_zero_16'] = pw.ljust(16, b'\0')[:16]
    keys['pw_zero_24'] = pw.ljust(24, b'\0')[:24]
    keys['pw_zero_32'] = pw.ljust(32, b'\0')[:32]
    keys['pw_rep_16'] = (pw * 8)[:16]
    keys['pw_rep_24'] = (pw * 8)[:24]
    keys['pw_rep_32'] = (pw * 8)[:32]
    keys['pw_rev_sha256'] = sha256(pw[::-1])
    keys['md5x2'] = md5(md5(pw).digest()).digest()
    keys['sha256md5'] = sha256(md5(pw).digest())
    keys['md5sha256'] = md5(sha256(pw)).digest()
    keys['sha1sha256'] = sha1(sha256(pw)).digest()
    keys['sha256sha1'] = sha256(sha1(pw).digest())
    keys['sha3_256'] = hashlib.sha3_256(pw).digest()
    keys['blake2b'] = hashlib.blake2b(pw).digest()[:32]
    keys['blake2s'] = hashlib.blake2s(pw).digest()
    keys['sha256_pwB64'] = sha256(base64.b64encode(pw))
    keys['sha256_pwB64URL'] = sha256(base64.urlsafe_b64encode(pw))
    keys['sha256_pwHex'] = sha256(pw.hex().encode())
    keys['hmac_empty_sha256'] = hmac.new(b'', pw, 'sha256').digest()
    keys['hmac_pw_empty'] = hmac.new(pw, b'', 'sha256').digest()
    keys['sha256_utf16le'] = sha256(pw.decode('latin-1').encode('utf-16le'))
    keys['sha256_utf16be'] = sha256(pw.decode('latin-1').encode('utf-16be'))
    if salt:
        keys['sha256_pw_salt'] = sha256(pw + salt)
        keys['sha256_salt_pw'] = sha256(salt + pw)
        keys['md5_pw_salt'] = md5(pw + salt).digest()
        keys['sha512_pw_salt'] = hashlib.sha512(pw + salt).digest()[:32]
    # PBKDF2
    for it in (1000, 4096, 10000, 100000):
        for kl in (16, 32):
            keys['pbkdf2_%d_%d' % (it, kl)] = hashlib.pbkdf2_hmac(
                'sha256', pw, salt or b'salt', it, kl)
    # EVP_BytesToKey (OpenSSL/crypto-js style)
    for klen, ivlen in ((32, 16), (16, 16), (32, 12)):
        d = b''
        prev = b''
        while len(d) < klen + ivlen:
            prev = md5(prev + pw + (salt if salt else b'')).digest()
            d += prev
        keys['evp_%d_%d' % (klen, ivlen)] = d[:klen]
    return keys


def make_heavy_keys(pw, salt=b''):
    """Slow KDFs - only run on typed/wordlist passwords."""
    keys = {}
    pw = pw.encode('utf-8') if isinstance(pw, str) else pw
    salt = salt if isinstance(salt, bytes) else b''
    if not HAVE_CRYPTO:
        return keys
    # Argon2id(salt, length, iterations, lanes, memory_cost) - needs >=8 byte salt.
    if len(salt) >= 8:
        try:
            # the exact scheme written by gov_encrypt.py (must stay in sync)
            keys['argon2_gov'] = Argon2id(salt, 32, 1, 3, 65536).derive(pw)
        except Exception:
            pass
        try:
            keys['argon2_std_16'] = Argon2id(salt, 16, 3, 4, 65536).derive(pw)
        except Exception:
            pass
    try:
        # t=3/lanes=4/m=64MiB (RFC 9106 recommended profile)
        keys['argon2_std'] = Argon2id(salt or b'salt-salt', 32, 3, 4, 65536).derive(pw)
    except Exception:
        pass
    try:
        keys['scrypt_14'] = Scrypt(salt=salt or b'salt', length=32, n=2 ** 14, r=8, p=1).derive(pw)
    except Exception:
        pass
    for it in (60000, 100000):
        try:
            keys['pbkdf2_hmac_%d' % it] = PBKDF2HMAC(
                algorithm=hashes.SHA256(), length=32,
                salt=salt or b'salt', iterations=it).derive(pw)
        except Exception:
            pass
    try:
        keys['hkdf_salt'] = HKDF(algorithm=hashes.SHA256(), length=32,
                                 salt=salt or b'', info=b'v1').derive(pw)
    except Exception:
        pass
    return keys
