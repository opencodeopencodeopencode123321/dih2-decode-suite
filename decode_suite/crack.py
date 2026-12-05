import itertools
import os
import re
import math
import random
import threading

from .scoring import score_bytes, ENGLISH_WORDS


# English letter frequencies (percent) for vigenere/substitution/affine cracking
FREQ_EN = {
    'E': 12.02, 'T': 9.10, 'A': 8.12, 'O': 7.68, 'I': 7.31, 'N': 6.95,
    'S': 6.28, 'R': 6.02, 'H': 5.92, 'D': 4.32, 'L': 3.98, 'U': 2.88,
    'C': 2.71, 'M': 2.61, 'F': 2.30, 'Y': 2.11, 'W': 2.09, 'G': 2.03,
    'P': 1.82, 'B': 1.49, 'V': 1.11, 'K': 0.69, 'X': 0.17, 'Q': 0.11,
    'J': 0.10, 'Z': 0.07,
}
FREQ_ORDER = 'ETAOINSHRDLCUMWFGYPBVKJXQZ'


# ---------------------------------------------------------------------------
# English quadgram model (for hill-climbing substitution cracking)
# ---------------------------------------------------------------------------
_CORPUS = (
    "The quick brown fox jumps over the lazy dog and the five boxing wizards "
    "jump quickly. How vexingly quick daft zebras jump. The flag is hidden in "
    "plain sight and only the careful reader will find the secret message that "
    "was buried deep inside the text of this very sentence. Attack at dawn "
    "tomorrow with all the troops moving towards the northern ridge before the "
    "sun comes up over the mountain. The general gave the order to march the "
    "army across the river and take the old bridge before the enemy could "
    "reinforce their position. Every good boy does fine but practice makes "
    "perfect so you should study hard and learn the lesson that the teacher "
    "gives to the whole class in the morning. The weather was cold and the "
    "wind blew across the empty street while the children played in the park "
    "behind the school. He opened the door and walked into the kitchen where "
    "the smell of fresh coffee filled the air. The company announced that they "
    "would hire more workers to build the new factory on the other side of the "
    "town. She wrote a long letter to her friend and told him all about the "
    "wonderful trip across the ocean and the amazing things that they saw "
    "along the way. The committee will meet again next week to decide how to "
    "spend the money that was raised during the charity event. Our team played "
    "very well and won the game in the final minutes of the match which made "
    "the crowd cheer loudly. Many people believe that reading is the best way "
    "to learn new things and improve the mind. The police arrived quickly and "
    "took control of the situation before anyone could get hurt. Technology "
    "changes every year and computers become faster and smaller all the time. "
    "Water freezes when the temperature drops below zero and turns into ice "
    "that covers the lake. The artist painted a beautiful picture of the "
    "mountains and the river that flowed through the valley below. I think "
    "that this problem is quite hard but if we work together we can solve it. "
    "Time flies when you are having fun and before you know it the day is "
    "over. The package arrived on time and was packed very carefully in a "
    "strong box. Everyone should drink enough water and eat healthy food to "
    "stay strong and active. The storm destroyed many houses and the "
    "government promised to help the families rebuild their homes. He studied "
    "all night for the exam and in the morning he felt confident that he "
    "would pass. The store sells fresh fruit and vegetables every day at a "
    "very good price. They walked along the beach and watched the waves crash "
    "against the rocks. My phone rang while I was in the meeting and everyone "
    "turned to look at me. The doctor said that the patient would recover "
    "quickly after the simple operation. Freedom and justice are important "
    "values that every nation should protect. The train left the station on "
    "time and arrived in the city two hours later. This message contains a "
    "hidden word that you must find and the answer is the key to the door. "
    "Send the code to the general before the enemy knows that we are here. "
    "The brave soldier walked through the forest without making a sound and "
    "found the secret base behind the waterfall. If you look closely you will "
    "notice that every sentence has a pattern and the pattern tells you what "
    "comes next. The winter came early that year and the snow covered the "
    "entire village by the end of the week. He bought a ticket and boarded "
    "the plane that was flying to the capital city across the ocean. "
)

_QUAD = {}
_QUAD_TOT = 0

# Optional external quadgram table: "4-gram COUNT" per line, ASCII.
# Falls back to the embedded corpus when the file is absent.
_QUAD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'quads.txt')


def _build_quads():
    global _QUAD_TOT
    _QUAD.clear()
    loaded = False
    if os.path.exists(_QUAD_FILE):
        try:
            with open(_QUAD_FILE, encoding='ascii') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) == 2 and len(parts[0]) == 4:
                        _QUAD[parts[0].upper()] = max(1, int(parts[1]))
            loaded = bool(_QUAD)
        except Exception:
            _QUAD.clear()
            loaded = False
    if not loaded:
        text = (_CORPUS + ' ' + ' '.join(sorted(ENGLISH_WORDS))).upper()
        for i in range(len(text) - 3):
            q = text[i:i + 4]
            if all(('A' <= c <= 'Z') or c == ' ' for c in q):
                _QUAD[q] = _QUAD.get(q, 0) + 1
    _QUAD_TOT = sum(_QUAD.values())


_QUAD_READY = False
_QUAD_LOCK = threading.Lock()


def _ensure_quads():
    global _QUAD_READY
    if _QUAD_READY:
        return
    with _QUAD_LOCK:
        if _QUAD_READY:
            return
        _build_quads()
        _QUAD_READY = True


def _norm(s):
    """Keep only A-Z (uppercased); every other char becomes a space."""
    out = []
    for c in s.upper():
        if 'A' <= c <= 'Z':
            out.append(c)
        else:
            out.append(' ')
    return ''.join(out)


def _quad_score(text):
    """Sum of Laplace-smoothed log probabilities of English 4-grams."""
    _ensure_quads()
    if len(text) < 4:
        return 0.0
    tot = 0.0
    for i in range(len(text) - 3):
        q = text[i:i + 4]
        tot += math.log((_QUAD.get(q, 0) + 1) / _QUAD_TOT)
    return tot


def _letters(s):
    return [c for c in s.upper() if 'A' <= c <= 'Z']


def _letter_freq(letters):
    f = [0] * 26
    for c in letters:
        f[ord(c) - 65] += 1
    return f


def _dec_shift(s, shift, ki_base=0):
    out = []
    ki = ki_base
    for ch in s:
        if 'A' <= ch <= 'Z':
            out.append(chr((ord(ch) - 65 - shift[ki % len(shift)]) % 26 + 65))
            ki += 1
        elif 'a' <= ch <= 'z':
            out.append(chr((ord(ch) - 97 - shift[ki % len(shift)]) % 26 + 97))
            ki += 1
        else:
            out.append(ch)
    return ''.join(out)


_LETTER_W = {
    ' ': 13.0, 'e': 12.7, 't': 9.1, 'a': 8.2, 'o': 7.5, 'i': 7.0, 'n': 6.7,
    's': 6.3, 'h': 6.1, 'r': 6.0, 'd': 4.3, 'l': 4.0, 'c': 2.8, 'u': 2.8,
    'm': 2.4, 'w': 2.4, 'f': 2.2, 'g': 2.0, 'y': 2.0, 'p': 1.9, 'b': 1.5,
    'v': 1.0, 'k': 0.8, 'x': 0.15, 'j': 0.15, 'q': 0.10, 'z': 0.07,
}


def _col_freq_score(dec):
    """Letter-frequency score for a single-byte-XOR column (works on short
    samples where word scoring is too sparse)."""
    s = 0.0
    for ch in dec:
        if 32 <= ch <= 126:
            s += _LETTER_W.get(chr(ch).lower(), 0.4) - 1.2
        else:
            s -= 25.0
    return s


def _single_byte_candidates(data, topk=8):
    """Best single-byte XOR keys for one column of a repeating-key XOR."""
    if not data:
        return [0]
    scored = []
    for k in range(256):
        dec = bytes(x ^ k for x in data)
        scored.append((_col_freq_score(dec), k))
    scored.sort(reverse=True)
    return [k for _, k in scored[:topk]] or [0]


def xor_crack(b, maxlen=3, topk=8):
    """Brute-force repeating-key XOR.

    Uses the classic per-column frequency shortlist: each column's best
    single-byte keys are combined and the full plaintexts scored. Linear in
    the key length instead of the O(256**klen) brute-force blow-up.
    """
    res = []
    n = len(b)
    if n < 4 or n > 4000:
        return res
    for klen in range(2, maxlen + 1):
        if klen > n:
            break
        cand = 8 if klen <= 3 else 4
        cols = [_single_byte_candidates(bytes(b[i::klen]), cand) for i in range(klen)]
        for combo in itertools.product(*cols):
            key = bytes(combo)
            pt = bytes(x ^ key[i % klen] for i, x in enumerate(b))
            sc = score_bytes(pt)
            if sc >= 5:
                res.append((sc, 'XOR%d %s' % (klen, ','.join(map(str, key))),
                            pt.decode('latin-1')))
    res.sort(reverse=True)
    return res[:topk]


def vigenere_crack(s, topk=4):
    """Crack Vigenere: every key length 2..maxk, per-column frequency shifts
    refined by coordinate ascent on full-text quadgram score."""
    letters = _letters(s)
    if len(letters) < 40:
        return []
    maxk = min(15, len(letters) // 3)
    out = []
    for klen in range(2, maxk + 1):
        shifts = []
        for i in range(klen):
            col = letters[i::klen]
            f = _letter_freq(col)
            N = max(1, len(col))
            bestsh, mx = 0, -1.0
            for sh in range(26):
                dot = sum(f[x] * FREQ_EN[chr(65 + (x - sh) % 26)] for x in range(26)) / N
                if dot > mx:
                    mx, bestsh = dot, sh
            shifts.append(bestsh)
        for _ in range(2):
            for i in range(klen):
                best = shifts[i]
                bestsc = None
                for sh in range(26):
                    shifts[i] = sh
                    pt = _dec_shift(s, shifts)
                    qs = _quad_score(_norm(pt))
                    if bestsc is None or qs > bestsc:
                        bestsc, best = qs, sh
                shifts[i] = best
        pt = _dec_shift(s, shifts)
        key = ''.join(chr(65 + sh) for sh in shifts)
        sc = score_bytes(pt.encode('latin-1', 'replace'))
        out.append((sc, 'VIGENERE-CRACK klen=%d key=%s' % (klen, key), pt))
    out.sort(reverse=True)
    return out[:topk]


def affine_crack(s, topk=3):
    letters = _letters(s)
    if len(letters) < 20:
        return []
    out = []
    for a in (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
        inv = pow(a, -1, 26)
        for b in range(26):
            res = []
            for ch in s:
                if 'A' <= ch <= 'Z':
                    res.append(chr(((ord(ch) - 65 - b) * inv) % 26 + 65))
                elif 'a' <= ch <= 'z':
                    res.append(chr((((ord(ch) - 97 - b) * inv) % 26) + 97))
                else:
                    res.append(ch)
            pt = ''.join(res)
            sc = score_bytes(pt.encode('latin-1', 'replace'))
            if sc >= 20:
                out.append((sc, 'AFFINE a=%d b=%d' % (a, b), pt))
    out.sort(reverse=True)
    return out[:topk]


def sub_crack(s, topk=2, restarts=10, max_passes=60):
    """Monoalphabetic substitution by stochastic hill-climbing over the key,
    fitness = English quadgram log-probability. First restart is seeded with
    the plain frequency-order mapping, the rest are random keys. max_passes is
    a generous ceiling; the all-pairs sweep stops early when a pass finds no
    improvement."""
    letters = _letters(s)
    if len(letters) < 30:
        return []
    f = _letter_freq(letters)
    order = sorted(range(26), key=lambda i: -f[i])

    # precompute letter positions so apply() is fast
    items = []  # (index into key, is_upper, output position)
    out = []
    for ch in s:
        o = ord(ch)
        if 65 <= o <= 90:
            items.append((o - 65, True, len(out)))
            out.append('A')
        elif 97 <= o <= 122:
            items.append((o - 97, False, len(out)))
            out.append('a')
        else:
            out.append(ch)

    def apply(key):
        for k, upper, pos in items:
            c = key[k]
            out[pos] = c if upper else c.lower()
        return ''.join(out)

    def fitness(key):
        return _quad_score(_norm(apply(key)))

    # frequency-order seed mapping
    seed = [''] * 26
    for rank, idx in enumerate(order):
        if f[idx] == 0:
            break
        seed[idx] = FREQ_ORDER[rank] if rank < 26 else chr(65 + idx)
    for i in range(26):
        if not seed[i]:
            seed[i] = chr(65 + i)
    seen = set()
    dup = []
    for i, c in enumerate(seed):
        if c in seen:
            dup.append(i)
        else:
            seen.add(c)
    missing = [chr(65 + i) for i in range(26) if chr(65 + i) not in seen]
    for i, c in zip(dup, missing):
        seed[i] = c

    def hillclimb(initial, max_evals=40000):
        key = list(initial)
        cur = fitness(key)
        evals = 1
        for _ in range(max_passes):
            improved = False
            for i in range(25):
                for j in range(i + 1, 26):
                    key[i], key[j] = key[j], key[i]
                    f2 = fitness(key)
                    evals += 1
                    if f2 > cur:
                        cur = f2
                        improved = True
                    else:
                        key[i], key[j] = key[j], key[i]
                    if evals >= max_evals:
                        return key, cur
            if not improved:
                break
        return key, cur

    best_key, best_sc = None, None
    key, sc = hillclimb(seed)
    best_key, best_sc = key, sc
    for _ in range(restarts - 1):
        rand = list('ABCDEFGHIJKLMNOPQRSTUVWXYZ')
        random.shuffle(rand)
        key, sc = hillclimb(rand)
        if sc > best_sc:
            best_key, best_sc = key, sc

    pt = apply(best_key)
    sc = score_bytes(pt.encode('latin-1', 'replace'))
    return [(sc, 'SUBSTITUTION-hillclimb', pt)] if sc >= 15 else []


def rail_fence_decode(s, n):
    L = len(s)
    rails = [0] * L
    r, down = 0, True
    for i in range(L):
        rails[i] = r
        if down:
            r += 1
            if r == n - 1:
                down = False
        else:
            r -= 1
            if r == 0:
                down = True
    rows = [''] * n
    idx = 0
    for i in range(n):
        for j in range(L):
            if rails[j] == i:
                rows[i] += s[idx]
                idx += 1
    out = []
    pos = [0] * n
    for j in range(L):
        out.append(rows[rails[j]][pos[rails[j]]])
        pos[rails[j]] += 1
    return ''.join(out)


def scytale_decode(s, w):
    L = len(s)
    rows = math.ceil(L / w)
    short = L % w
    grid = [[''] * w for _ in range(rows)]
    idx = 0
    for c in range(w):
        ncol = rows
        if short and c >= short:
            ncol -= 1
        for r in range(ncol):
            if idx < L:
                grid[r][c] = s[idx]
                idx += 1
    return ''.join(''.join(row) for row in grid)


def columnar_decode(s, key):
    cols = len(key)
    order = sorted(range(cols), key=lambda i: key[i].lower())
    rows = math.ceil(len(s) / cols)
    short = len(s) % cols
    grid = [[''] * cols for _ in range(rows)]
    idx = 0
    for col in order:
        nrow = rows if col < short else rows - 1
        for r in range(nrow):
            if idx < len(s):
                grid[r][col] = s[idx]
                idx += 1
    return ''.join(''.join(row) for row in grid)


def transposition_crack(s, topk=4):
    """Rail fence + scytale/columnar, no key. Best-scored outputs only."""
    out = []
    for n in range(2, min(13, len(s))):
        if len(s) // n < 2:
            continue
        pt = rail_fence_decode(s, n)
        sc = score_bytes(pt.encode('latin-1', 'replace'))
        if sc >= 15:
            out.append((sc, 'RAILFENCE rails=%d' % n, pt))
    for w in range(2, min(31, len(s) // 2)):
        pt = scytale_decode(s, w)
        sc = score_bytes(pt.encode('latin-1', 'replace'))
        if sc >= 15:
            out.append((sc, 'SCYTALE width=%d' % w, pt))
    out.sort(reverse=True)
    return out[:topk]
