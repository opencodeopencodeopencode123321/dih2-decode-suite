import base64
import bisect
import collections
import hashlib
import itertools
import math
import re
import threading
import time

from ._compat import (
    HAVE_CRYPTO, HAVE_PYD,
    AESGCM, AESCCM, AESOCB3, AESSIV, AESGCMSIV, ChaCha20Poly1305, Argon2id,
    PYAES, unpad, Counter, ChaCha20, Salsa20, Blowfish, ARC4, DES3, CAST,
)
from .scoring import score_bytes, nice
from .crypto import make_keys, make_heavy_keys
from .formats import FORMAT_DECODERS, decode_b64, decode_b64url
from .ciphers import (
    BYTE_TRANSFORMS, STRING_CIPHERS, TRANSPOSED_INPUTS, COMPRESSORS,
    morse_decode, vigenere,
)
from .crack import (
    xor_crack, affine_crack, sub_crack, vigenere_crack, transposition_crack,
    columnar_decode,
)
from .wordlist import COMMON_PASSWORDS
from .magic import identify_hash, magic_chain

MAX_ANALYZED = 5000
HEAVY_WORDLIST_CAP = 20


class Decoder:
    def __init__(self, text, password, max_sweep, use_wordlist, heavy, stop_evt, progress, q):
        self.text = text
        self.password = password if password else None
        self.max_sweep = max_sweep
        self.use_wordlist = use_wordlist
        self.heavy = heavy
        self.stop_evt = stop_evt
        self.progress = progress
        self.q = q
        self.results = []
        self.lock = threading.Lock()
        self.seen = {}
        self.analyzed = set()
        self.an_lock = threading.Lock()
        self.tab = threading.local()
        self._attempt_count = {}
        self._analyzed_n = 0

    def _try_mark(self, key):
        with self.an_lock:
            if key in self.analyzed:
                return False
            if self._analyzed_n >= MAX_ANALYZED:
                return False
            self.analyzed.add(key)
            self._analyzed_n += 1
            return True

    def _attempt(self, note, tab=None):
        t = tab or getattr(self.tab, 'tab', 'Formats')
        c = self._attempt_count.get(t, 0) + 1
        self._attempt_count[t] = c
        if c <= 400 or c % 100 == 0:
            try:
                self.q.put(('attempt', (t, note)))
            except Exception:
                pass

    def progress_(self, msg):
        if self.progress:
            try:
                self.progress(msg)
            except Exception:
                pass

    def stopped(self):
        return self.stop_evt.is_set()

    def add(self, b, method, score=None, tab=None):
        if not b or self.stopped():
            return
        s = score if score is not None else score_bytes(b)
        tab_name = tab or getattr(self.tab, 'tab', 'Formats')
        if s < 5:
            self._attempt('%s -> (no readable text)' % method, tab_name)
            return
        txt = nice(b)
        with self.lock:
            if txt in self.seen:
                idx = self.seen[txt]
                if s > self.results[idx][0] + 1:
                    self.results[idx] = (s, method, txt)
                    self.q.put(('result', (tab_name, s, method, txt)))
                return
            self.seen[txt] = len(self.results)
            self.results.append((s, method, txt))
            self.q.put(('result', (tab_name, s, method, txt)))

    # ---------------------------------------------------------------
    def _spawn(self, fn):
        def _wrap():
            try:
                fn()
            except Exception as e:
                try:
                    self.q.put(('status', 'Worker crashed: %s' % e))
                except Exception:
                    pass
            finally:
                try:
                    self.q.put(('worker_done', getattr(self.tab, 'tab', None)))
                except Exception:
                    pass
        t = threading.Thread(target=_wrap, daemon=True)
        t.start()
        return t

    def run(self):
        t0 = time.time()
        self.progress_('Starting decode (parallel strategies)...')
        targets = [self.worker_formats, self.worker_bytes,
                   self.worker_crack, self.worker_analysis]
        if self.password:
            targets.append(self.worker_password_fast)
            if self.heavy:
                targets.append(self.worker_password_heavy)
        elif self.use_wordlist:
            targets.append(self.worker_wordlist_fast)
            if self.heavy:
                targets.append(self.worker_wordlist_heavy)
        if not self.password and self.max_sweep:
            targets.append(self.sweep_worker)
        workers = [self._spawn(fn) for fn in targets]
        for w in workers:
            w.join()
        self.progress_('All strategies finished in %.1fs (%d candidates).'
                       % (time.time() - t0, len(self.results)))
        try:
            self.q.put(('done', None))
        except Exception:
            pass

    # ---------------------------------------------------------------
    def variants(self):
        raw = self.text.strip()
        out = {raw}
        for p in ('v1:', 'enc:v1:', 'ctf:v1:', 'enc:v2:', 'U2FsdGVkX1', '0x', 'salted_'):
            if raw.startswith(p):
                out.add(raw[len(p):])
                out.add(raw[len(p):].strip())
        return out

    def worker_formats(self):
        self.tab.tab = 'Formats'
        for v in self.variants():
            if self.stopped():
                return
            self.analyze(v)

    def worker_bytes(self):
        self.tab.tab = 'Byte Ciphers'
        raws = set()
        for v in self.variants():
            raws.add(v.encode('latin-1', 'ignore'))
        rb = self.raw_bytes()
        if rb:
            raws.add(rb)
        for b in raws:
            if self.stopped():
                return
            for lab, out in BYTE_TRANSFORMS(b):
                self.add(out, 'bytes:' + lab, tab='Byte Ciphers')
            try:
                m = morse_decode(b.decode('ascii'))
                if m:
                    self.add(m.encode(), 'morse', tab='Byte Ciphers')
            except Exception:
                pass

    def worker_crack(self):
        """No-password cracker: multi-byte XOR, vigenere, affine, substitution,
        rail fence, scytale, columnar (with password if provided)."""
        self.tab.tab = 'Crack'
        for v in self.variants():
            if self.stopped():
                return
            rb = self.raw_bytes()
            if rb:
                for sc, lab, pt in xor_crack(rb, 3):
                    if self.stopped():
                        return
                    self.add(pt.encode('latin-1', 'replace') if isinstance(pt, str) else pt,
                             lab, tab='Crack')
            for sc, lab, pt in affine_crack(v):
                if self.stopped():
                    return
                self.add(pt.encode('latin-1', 'replace'), lab, tab='Crack')
            for sc, lab, pt in sub_crack(v):
                if self.stopped():
                    return
                self.add(pt.encode('latin-1', 'replace'), lab, tab='Crack')
            for sc, lab, pt in vigenere_crack(v):
                if self.stopped():
                    return
                self.add(pt.encode('latin-1', 'replace'), lab, tab='Crack')
            for sc, lab, pt in transposition_crack(v):
                if self.stopped():
                    return
                self.add(pt.encode('latin-1', 'replace'), lab, tab='Crack')
            if self.password and len(self.password) >= 2:
                pt = columnar_decode(v, self.password)
                if pt and pt != v:
                    sc = score_bytes(pt.encode('latin-1', 'replace'))
                    if sc >= 15:
                        self.add(pt.encode('latin-1', 'replace'),
                                 'COLUMNAR key=%s' % self.password, tab='Crack')
            self.progress_('Crack strategies done.')

    def worker_analysis(self):
        """Quick static analysis hints about the input (entropy, magic, layout)."""
        self.tab.tab = 'Analysis'
        s = self.text.strip()
        hints = []
        hints.append('Input length: %d chars' % len(s))
        for p in ('v1:', 'enc:v1:', 'ctf:v1:', 'U2FsdGVkX1', 'Salted__', '0x'):
            if s.startswith(p):
                hints.append('Detected prefix: %r' % p)
        if s.isdigit():
            hints.append('All digits - try decimal/ASCII split.')
        if re.fullmatch(r'[0-9A-Fa-f\s]+', s) and not s[:1].isdigit():
            hints.append('Looks like hex (may be hex-encoded bytes).')
        rb = self.raw_bytes()
        if rb:
            hints.append('base64url-decodes to %d bytes' % len(rb))
            ent = 0.0
            cc = collections.Counter(rb)
            n = len(rb)
            ent = -sum((c / n) * math.log2(c / n) for c in cc.values())
            hints.append('Byte entropy: %.2f bits (high = encrypted/compressed)' % ent)
            if len(rb) >= 44:
                hints.append('Layout salt16+nonce12+ct+tag16 possible -> gov_encrypt (Argon2id+GCM)')
            magic = [(b'\x78\x9c', 'zlib'), (b'\x1f\x8b', 'gzip'), (b'BZh', 'bzip2'),
                     (b'PK\x03\x04', 'zip'), (b'%PDF', 'PDF'), (b'\x89PNG', 'PNG'),
                     (b'\xff\xd8\xff', 'JPEG'), (b'7z\xbc', '7z'), (b'Rar!', 'RAR')]
            for mg, name in magic:
                if rb.startswith(mg):
                    hints.append('Magic bytes: %s!' % name)
            if s.strip().startswith('<~'):
                hints.append('ascii85 (btoa) format.')
        else:
            hints.append('Does not look like base64 - trying raw text ciphers.')
        try:
            b = s.encode('ascii')
            if len(b) % 4 == 0 and re.fullmatch(rb'[A-Za-z0-9+/=\s]*', b):
                hints.append('Looks like standard base64.')
        except Exception:
            pass
        for h in hints:
            if self.stopped():
                return
            self.add(h.encode('utf-8'), '', score=5, tab='Analysis')
        try:
            for h in identify_hash(self.text):
                if self.stopped():
                    return
                self.add(h.encode('utf-8'), '', score=5, tab='Analysis')
            src = rb if rb else s.encode('utf-8')
            path, final = magic_chain(src)
            if len(path) > 0:
                self.add(final, 'MAGIC: ' + ' -> '.join(['input'] + path), tab='Analysis')
        except Exception:
            pass

    def worker_password_fast(self):
        self.tab.tab = 'Password'
        self.progress_('Password mode: trying fast ciphers...')
        raw = self.raw_bytes()
        # 1) the known gov_encrypt scheme (salt16|nonce12|ct+tag16, Argon2id)
        self.try_gov(self.password)
        # 2) vigenere over the text with the password
        self.try_vigenere(self.password)
        salts = [b'', raw[:8], raw[:12], raw[:16]] if raw else [b'']
        for salt in salts:
            if self.stopped():
                return
            keys = make_keys(self.password, salt)
            if HAVE_CRYPTO:
                self.try_aead_crypto(keys, raw, salt)
            if HAVE_PYD:
                self.try_modes_pyd(keys, raw, salt)
            self.try_streams(keys, raw, salt)
        self.progress_('Password mode: fast ciphers done.')

    def worker_password_heavy(self):
        self.tab.tab = 'Heavy'
        self.progress_('Heavy KDF mode: Argon2id/scrypt/PBKDF2...')
        raw = self.raw_bytes()
        salts = [b'', raw[:16]] if raw else [b'']
        for salt in salts:
            if self.stopped():
                return
            keys = make_heavy_keys(self.password, salt)
            if HAVE_CRYPTO:
                self.try_aead_crypto(keys, raw, salt)
            if HAVE_PYD:
                self.try_modes_pyd(keys, raw, salt)
            self.try_streams(keys, raw, salt)
        self.progress_('Heavy KDF mode: done.')

    def worker_wordlist_fast(self):
        self.tab.tab = 'Password'
        self.progress_('Word list: trying fast ciphers...')
        raw = self.raw_bytes()
        words = []
        for w in COMMON_PASSWORDS:
            words.append(w)
            words.append(w.capitalize())
            words.append(w.upper())
            for d in '0123456789':
                words.append(w + d)
            words.append(w + '123')
        seen = set()
        uniq = []
        for w in words:
            if w not in seen:
                seen.add(w)
                uniq.append(w)
        n = 0
        base_set = set(COMMON_PASSWORDS)
        for w in uniq:
            if self.stopped():
                return
            n += 1
            if n % 10 == 0:
                self.progress_('Word list fast: %s (%d/%d)' % (w, n, len(uniq)))
            self.try_gov(w)
            self.try_vigenere(w)
            if w in base_set:
                salts = [b'', raw[:16]] if raw else [b'']
                for salt in salts:
                    keys = make_keys(w, salt)
                    if HAVE_CRYPTO:
                        self.try_aead_crypto(keys, raw, salt)
                    self.try_streams(keys, raw, salt)
            else:
                self.fast_try(w, raw, lab='WL')
        self.progress_('Word list fast: done (%d words).' % n)

    def worker_wordlist_heavy(self):
        self.tab.tab = 'Heavy'
        self.progress_('Word list: heavy KDFs (capped to %d words)...' % HEAVY_WORDLIST_CAP)
        raw = self.raw_bytes()
        n = 0
        for w in COMMON_PASSWORDS:
            if self.stopped():
                return
            n += 1
            if n % 5 == 0:
                self.progress_('Word list heavy: %s (%d/%d)' % (w, n, len(COMMON_PASSWORDS)))
            if n > HEAVY_WORDLIST_CAP:
                if raw:
                    self.fast_try(w, raw, lab='WLH')
                continue
            for salt in ([b'', raw[:16]] if raw else [b'']):
                keys = make_heavy_keys(w, salt)
                if HAVE_CRYPTO:
                    self.try_aead_crypto(keys, raw, salt)
                self.try_streams(keys, raw, salt)
        self.progress_('Word list heavy: done.')

    # ---------------------------------------------------------------
    def analyze(self, s, depth=0):
        if self.stopped() or depth > 6:
            return
        if isinstance(s, bytes):
            self.analyze_bytes(s, depth)
            return
        if not s.strip():
            return
        key = 's:' + s
        if not self._try_mark(key):
            return
        self.add(s.encode('utf-8', 'replace'), 'plaintext')
        self.analyze_bytes(s.encode('latin-1', 'ignore'), depth + 1)
        for lab, fn in FORMAT_DECODERS:
            if self.stopped():
                return
            try:
                out = fn(s)
            except Exception:
                continue
            if out and out != s.encode('latin-1', 'ignore'):
                self.add(out, 'format:' + lab)
                self.analyze_bytes(out, depth + 1)
        for lab, x in TRANSPOSED_INPUTS(s):
            for fname, fn in (('b64', decode_b64), ('b64url', decode_b64url)):
                try:
                    out = fn(x)
                    if out:
                        self.add(out, '%s(%s)' % (fname, lab))
                        self.analyze_bytes(out, depth + 1)
                except Exception:
                    pass
        for lab, out in STRING_CIPHERS(s):
            if out and out != s:
                self.add(out.encode('latin-1'), 'string:' + lab)
                # Only recurse on the first level: chainging caesar/rot/atbash
                # on top of each other explodes combinatorially for no gain.
                if depth == 0:
                    self.analyze(out, depth + 1)

    def analyze_bytes(self, b, depth=0):
        if self.stopped() or depth > 6:
            return
        if not b:
            return
        key = b'b:' + bytes(b[:64])
        if not self._try_mark(key):
            return
        for lab, fn in COMPRESSORS:
            if self.stopped():
                return
            try:
                out = fn(b)
                if out and len(out) < len(b) * 10:
                    self.add(out, 'compress:' + lab)
                    self.analyze_bytes(out, depth + 1)
            except Exception:
                pass
        for lab, out in BYTE_TRANSFORMS(b):
            if self.stopped():
                return
            self.add(out, 'bytes:' + lab, tab='Byte Ciphers')
        try:
            m = morse_decode(b.decode('ascii'))
            if m:
                self.add(m.encode(), 'morse', tab='Byte Ciphers')
        except Exception:
            pass
        try:
            if re.fullmatch(rb'[0-9A-Fa-f\s]+', b) and len(b) < 4000:
                out = bytes.fromhex(b.decode().replace(' ', '').replace('\n', ''))
                self.add(out, 'hex_decode')
                self.analyze_bytes(out, depth + 1)
        except Exception:
            pass

    # ---------------------------------------------------------------
    def raw_bytes(self):
        try:
            b = self.text.strip().encode('ascii')
            for p in ('v1:', 'enc:v1:', 'ctf:v1:'):
                if b.startswith(p.encode()):
                    b = b[len(p):]
                    break
            return base64.urlsafe_b64decode(b + b'=' * (-len(b) % 4))
        except Exception:
            return None

    def try_gov(self, password):
        raw = self.raw_bytes()
        if not HAVE_CRYPTO or not raw or len(raw) < 44:
            return
        try:
            salt, nonce, blob = raw[:16], raw[16:28], raw[28:]
            key = Argon2id(salt, 32, 1, 3, 65536).derive(password.encode('utf-8'))
            pt = AESGCM(key).decrypt(nonce, blob, None)
            self.add(pt, 'GOV_ENCRYPT (argon2id+salt16+nonce12+gcm)', tab='Password')
        except Exception:
            self._attempt('GOV_ENCRYPT argon2id+salt16+nonce12+gcm -> (no match)', 'Password')

    def try_vigenere(self, password):
        s = self.text.strip()
        for p in ('v1:', 'enc:v1:', 'ctf:v1:'):
            if s.startswith(p):
                s = s[len(p):]
                break
        alphas = [
            ('ascii', ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~'),
            ('b64url', 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'),
            ('b64', 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'),
        ]
        for aname, alpha in alphas:
            for direction in (1, -1):
                out = vigenere(s, password, alpha, direction)
                if out and out != s:
                    self.add(out.encode('latin-1', 'replace'),
                             'vigenere:%s%s' % (aname, 'dec' if direction == -1 else 'enc'),
                             tab='Password')

    # ---------------------------------------------------------------
    def try_aead_crypto(self, keys, raw, salt):
        if not raw or not HAVE_CRYPTO:
            return
        layouts = [
            (0, 12, 16), (0, 16, 16), (0, 12, 12), (0, 16, 12),
            (8, 12, 16), (8, 16, 16), (12, 12, 16), (12, 16, 16),
            (16, 12, 16), (16, 16, 16), (16, 12, 12),
        ]
        for (off, nlen, tlen) in layouts:
            if self.stopped():
                return
            if off + nlen + tlen >= len(raw):
                continue
            nonce = raw[off:off + nlen]
            ct = raw[off + nlen:len(raw) - tlen]
            tag = raw[len(raw) - tlen:]
            for kname, key in keys.items():
                if len(key) not in (16, 24, 32):
                    continue
                self._attempt('AEAD %s L[%d/%d/%d]' % (kname, off, nlen, tlen), 'Password')
                try:
                    pt = AESGCM(key).decrypt(nonce, ct + tag, None)
                    self.add(pt, 'AES-GCM %s L[%d/%d/%d]' % (kname, off, nlen, tlen))
                except Exception:
                    pass
                try:
                    pt = ChaCha20Poly1305(key).decrypt(nonce, ct + tag, None)
                    self.add(pt, 'ChaCha20Poly1305 %s L[%d/%d/%d]' % (kname, off, nlen, tlen))
                except Exception:
                    pass
                try:
                    pt = AESCCM(key).decrypt(nonce, ct + tag, None)
                    self.add(pt, 'AES-CCM %s L[%d/%d/%d]' % (kname, off, nlen, tlen))
                except Exception:
                    pass
                if nlen == 12:
                    try:
                        pt = AESOCB3(key).decrypt(nonce, ct + tag, None)
                        self.add(pt, 'AES-OCB3 %s L[%d/%d/%d]' % (kname, off, nlen, tlen))
                    except Exception:
                        pass
                try:
                    pt = AESGCMSIV(key).decrypt(nonce, ct + tag, None)
                    self.add(pt, 'AES-GCM-SIV %s L[%d/%d/%d]' % (kname, off, nlen, tlen))
                except Exception:
                    pass
                if len(key) >= 32:
                    try:
                        pt = AESSIV(key).decrypt(nonce, ct + tag, None)
                        self.add(pt, 'AES-SIV %s L[%d/%d/%d]' % (kname, off, nlen, tlen))
                    except Exception:
                        pass
        for (off, nlen, tlen) in ((0, 12, 16), (0, 16, 16), (16, 12, 16)):
            if self.stopped():
                return
            if off + nlen + tlen >= len(raw):
                continue
            nonce = raw[off:off + nlen]
            tag = raw[off + nlen:off + nlen + tlen]
            ct = raw[off + nlen + tlen:]
            if not ct:
                continue
            for kname, key in keys.items():
                if len(key) not in (16, 24, 32):
                    continue
                self._attempt('AEAD(tagfirst) %s L[%d/%d/%d]' % (kname, off, nlen, tlen), 'Password')
                try:
                    pt = AESGCM(key).decrypt(nonce, ct + tag, None)
                    self.add(pt, 'AES-GCM(tagfirst) %s L[%d/%d/%d]' % (kname, off, nlen, tlen))
                except Exception:
                    pass
                try:
                    pt = ChaCha20Poly1305(key).decrypt(nonce, ct + tag, None)
                    self.add(pt, 'ChaCha20Poly1305(tagfirst) %s L[%d/%d/%d]' % (kname, off, nlen, tlen))
                except Exception:
                    pass

    def try_modes_pyd(self, keys, raw, salt):
        if not raw or not HAVE_PYD:
            return
        for kname, key in keys.items():
            if len(key) not in (16, 24, 32):
                continue
            self._attempt('AES modes %s (CBC/CTR/CFB/OFB/ECB)' % kname, 'Password')
            for (off, ivlen) in ((0, 16), (8, 16), (16, 16)):
                if self.stopped():
                    return
                if off + ivlen >= len(raw):
                    continue
                iv = raw[off:off + ivlen]
                ct = raw[off + ivlen:]
                if len(ct) == 0 or len(ct) % 16 != 0:
                    continue
                try:
                    c = PYAES.new(key, PYAES.MODE_CBC, iv=iv)
                    pt = unpad(c.decrypt(ct), 16)
                    self.add(pt, 'AES-CBC %s off%d' % (kname, off))
                except Exception:
                    pass
            for (off, ivlen) in ((0, 16), (8, 16), (16, 16), (0, 12)):
                if self.stopped():
                    return
                if off + ivlen >= len(raw):
                    continue
                iv = raw[off:off + ivlen]
                ct = raw[off + ivlen:]
                try:
                    if ivlen != 16:
                        raise ValueError
                    ctr = Counter.new(128, initial_value=int.from_bytes(iv, 'big'))
                    c = PYAES.new(key, PYAES.MODE_CTR, counter=ctr)
                    pt = c.decrypt(ct)
                    self.add(pt, 'AES-CTR %s off%d' % (kname, off))
                except Exception:
                    pass
                try:
                    c = PYAES.new(key, PYAES.MODE_CFB, iv=iv, segment_size=128)
                    pt = c.decrypt(ct)
                    self.add(pt, 'AES-CFB %s off%d' % (kname, off))
                except Exception:
                    pass
                try:
                    c = PYAES.new(key, PYAES.MODE_OFB, iv=iv)
                    pt = c.decrypt(ct)
                    self.add(pt, 'AES-OFB %s off%d' % (kname, off))
                except Exception:
                    pass
                if ivlen == 16:
                    try:
                        c = PYAES.new(key, PYAES.MODE_ECB)
                        pt = unpad(c.decrypt(ct), 16)
                        self.add(pt, 'AES-ECB %s off%d' % (kname, off))
                    except Exception:
                        pass
            for cipher in ('blowfish', 'des3', 'cast'):
                for (off, ivlen) in ((0, 8), (8, 8)):
                    if self.stopped():
                        return
                    if off + ivlen >= len(raw):
                        continue
                    iv = raw[off:off + ivlen]
                    ct = raw[off + ivlen:]
                    try:
                        if cipher == 'blowfish':
                            c = Blowfish.new(key[:16], Blowfish.MODE_CBC, iv=iv)
                        elif cipher == 'des3':
                            c = DES3.new(key[:24], DES3.MODE_CBC, iv=iv)
                        else:
                            c = CAST.new(key[:16], CAST.MODE_CBC, iv=iv)
                        pt = unpad(c.decrypt(ct), 8)
                        self.add(pt, '%s-CBC %s off%d' % (cipher, kname, off))
                    except Exception:
                        pass

    def try_streams(self, keys, raw, salt):
        if not raw:
            return
        for kname, key in keys.items():
            if self.stopped():
                return
            self._attempt('streams %s (RC4/XOR/ChaCha20)' % kname, 'Byte Ciphers')
            for off in (0, 16):
                if off >= len(raw):
                    continue
                ct = raw[off:]
                try:
                    c = ARC4.new(key)
                    pt = c.decrypt(ct)
                    self.add(pt, 'RC4 %s off%d' % (kname, off), tab='Byte Ciphers')
                except Exception:
                    pass
            for mode in ('repeat', 'ofb'):
                ks = b''
                if mode == 'repeat':
                    ks = (key * ((len(raw) // len(key)) + 1))[:len(raw)]
                else:
                    prev = key
                    while len(ks) < len(raw):
                        prev = hashlib.sha256(prev).digest()
                        ks += prev
                    ks = ks[:len(raw)]
                pt = bytes(a ^ b for a, b in zip(raw, ks))
                self.add(pt, 'XOR %s %s' % (mode, kname), tab='Byte Ciphers')
            if HAVE_PYD and len(key) in (32,):
                try:
                    c = ChaCha20.new(key=key, nonce=(raw[:8] or b'\0' * 8))
                    pt = c.decrypt(raw[16:] if len(raw) > 16 else raw)
                    self.add(pt, 'ChaCha20 %s' % kname, tab='Byte Ciphers')
                except Exception:
                    pass
                try:
                    c = Salsa20.new(key=key, nonce=(raw[:8] or b'\0' * 8))
                    pt = c.decrypt(raw[16:] if len(raw) > 16 else raw)
                    self.add(pt, 'Salsa20 %s' % kname, tab='Byte Ciphers')
                except Exception:
                    pass

    # ---------------------------------------------------------------
    def sweep_worker(self):
        self.tab.tab = 'Sweep'
        alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        raw = self.raw_bytes()
        if not raw:
            return
        lengths = list(range(1, self.max_sweep + 1))
        counts = [26 ** n for n in lengths]
        cum = [0]
        for c in counts:
            cum.append(cum[-1] + c)
        total = cum[-1]
        self._sweep_total = total
        t0 = time.time()
        self.progress_('Sweep: A-Z up to length %d (%d passwords) in alphabetical order'
                       % (self.max_sweep, total))
        n = 0
        for gi in range(total):
            if self.stopped():
                return
            li = bisect.bisect_right(cum, gi) - 1
            off = gi - cum[li]
            ln = li + 1
            chars = [''] * ln
            for pos in range(ln - 1, -1, -1):
                off, r = divmod(off, 26)
                chars[pos] = alpha[r]
            pw = ''.join(chars)
            self.fast_try(pw, raw)
            n += 1
            self._attempt('pw=%s (%d/%d)' % (pw, n, total), tab='Sweep')
            if n % 20000 == 0:
                el = time.time() - t0
                rate = n / max(0.001, el)
                self.progress_('Sweep %d/%d pw=%s %.0f/s eta=%.0fs'
                               % (n, total, pw, rate, (total - n) / rate))
        self.progress_('Sweep complete: %d passwords tried' % n)

    def fast_try(self, pw, raw, lab='SWEEP'):
        """Cheap key derivations + AEAD for the A-Z sweep / word list."""
        pw = pw.encode('utf-8')
        keys = [(hashlib.sha256(pw).digest(), 'sha256'),
                (hashlib.md5(pw).digest(), 'md5'),
                (hashlib.sha1(pw).digest()[:16], 'sha1'),
                (hashlib.sha512(pw).digest()[:32], 'sha512')]
        for key, kn in keys:
            if len(key) not in (16, 24, 32):
                continue
            for (off, nlen, tlen) in ((0, 12, 16), (0, 16, 16), (16, 12, 16)):
                if off + nlen + tlen >= len(raw):
                    continue
                nonce = raw[off:off + nlen]
                ct = raw[off + nlen:len(raw) - tlen]
                tag = raw[len(raw) - tlen:]
                if HAVE_PYD:
                    try:
                        c = PYAES.new(key, PYAES.MODE_GCM, nonce=nonce, mac_len=tlen)
                        pt = c.decrypt_and_verify(ct, tag)
                        self.add(pt, '%s GCM(%s) pw=%s' % (lab, kn, pw.decode()), tab='Sweep')
                    except Exception:
                        pass
                elif HAVE_CRYPTO:
                    try:
                        pt = AESGCM(key).decrypt(nonce, ct + tag, None)
                        self.add(pt, '%s GCM(%s) pw=%s' % (lab, kn, pw.decode()), tab='Sweep')
                    except Exception:
                        pass
