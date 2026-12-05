import re
import json

# English word list (common words) used for plaintext scoring
ENGLISH_WORDS = set("""
the be to of and a in that have i it for not on with he as you do at this but his by from
they we say her she or an will my one all would there their what so up out if about who get which
go me when make can like time no just him know take people into year your good some could them see
other than then now look only come its over think also back after use two how our work first well
way even new want because any these give day most us is are was were has had been get should could
word where put mean does set which find last right text week month name family great most many
over world school state run keep child never leave start city yes both three
read every last letter under above school house
love real life also need own too home small big large little old young high low short long
own ask went kind large end turn why men woman boy girl night morning afternoon evening
today tomorrow yesterday year month week hour minute second always never often sometimes
thing nothing something everything anyone someone everyone hand head face eye ear nose mouth
hand foot leg arm body blood heart water fire earth wind rain snow ice sun moon star light
dark red blue green black white color colour number system question power fact money change
way side left right front back near far open close start stop move walk run jump sit stand
go came come took take make made see saw think thought knew know new now way thing time
encrypt encrypt decrypted secret password tuff flag win message decode decode encoded string
vigenere cipher gcm argon gcmsiv aes chacha base64 ascii hex rot caesar shift key nonce salt
tag ciphertext plaintext verify code program python javascript rust library tool app gui
text input output result word recognition bruteforce brute force crypto crypt crypted decrypt
hello world admin user login welcome success failure true false yes no null none
name email phone address city country language english spanish french german
please thanks thank welcome sorry excuse goodbye friend family love
also should could would might must need want like love hate see watch hear listen
food water drink eat sleep play work study learn teach write read speak talk
up down left right here there where when why how what who whom whose which
test fine win read crack cracked sweep message phrase flag hidden sight plain
decoder encoder suite universal best attempt try found wrong right answer question
solution solve solved correctly correct guess guessed lock key open close enter exit
""".split())

ENGLISH_WORDS.update("""
attack dawn advance agent agreed air along amount animal answer appear apple arrive area
army asked aware away baby back ball bank base beach bear beat became become bed been
begin behave belief belong beside best better between beyond big bird birth black block
blood blow blue board boat body bone born bottom bought bowl brain branch brave bread
break breath bridge bright bring broke broken brother brought brown brush build burn
burst business busy butter button buy cage cake call calm camera camp candy captain car
card care careful carry case catch cause cell center chain chance change charge cheap
check cheese chest chicken chief child choose church circle class clean clear climb
clock close cloth cloud coast coffee cold color cook cool corner correct count cover
cow cream cross crowd cry cup curious current cut dance danger dark dear death decide
deep desert desk destroy detail develop dictionary did differ difficult dinner direct
discover dish divide doctor dog doll dollar done door double doubt down draw dream dress
drink drive drop drove dry during dust each eager ear earn earth east easy edge effect
effort egg eight either electric elephant else empty end enemy enjoy enough enter entire
equal escape especially even evening ever every exact example except expect explain
express eye face fact fail fair fall family famous far farm fast fat father favorite
fear feed feel fell felt fence few field fight figure fill film final finally finger
fire first fish fit five fix flat floor fly follow food foot force forest forget
forward found four frame free fresh friend front fruit fuel full fun future game garden
gas gate gather gave general gentle giant girl give glad glass globe glory gold gone
good grass gray great green ground group grow guard guess guide gun half hall hand hang
happy hard hat hate head health hear heard heart heat heavy held help helpful here
heroes hers hidden high hill history hit hold hole holiday home hope horse hospital hot
hour huge human hundred hungry hunt hurry hurt ice idea imagine inch include indeed
insist instant instead interesting island issue itself join joy judge jump just keep
kept key kind kitchen knew knee knife knock know lady lake land language lap large last
late laugh lay lead leaf learn least leave led left leg lend less lesson let letter
level library lie life lift light like line lion list listen little live load local
lock log lonely long look lord lose lost lot loud love lovely low luck machine main
major make man manage many map mark market marry matter meal mean measure meet melody
member mention mercy merit message metal method middle might mile milk million mind mine
minute mirror miss mistake model moment money monkey month moon more morning most mother
motion mountain mouse mouth move movie much music must nail name narrow nation native
nature near nearly neck need needle neighbor neither nerve nest never new news nice night
nine noble nobody noise none nor north nose note nothing notice noun now number nurse
object ocean occur offer office often oil old once one onion only onto open operate
opinion opposite or orange order ordinary other ought outside oven over own page pain
paint pair pan paper park part party pass past path pause peace pen people perhaps
period person pet photo phrase pick picture piece pig pile pink pipe place plain plan
plant plastic plate play plenty plot poem point pole police poor possible pot pour
power practice praise pray prefer prepare present pretty price pride print probably
problem produce product promise prove provide pull purpose push put queen question quick
quiet quite race radio rain raise range rather reach read ready real reason receive
record red remain remember remove rent repair repeat reply report rest return rice rich
ride right ring rise river road rock roll room root rope rose round route row rule run
sad safe said sail sale same sand sat save scale scare school science score sea search
season seat second secret see seem seen sell send sense serve seven several shade shake
shall shape share sharp she sheep sheet shelf shine ship shirt shock shoe shop shore
short should shoulder shout show shut sick side sight sign silent silk silly silver
simple since sing sir sister sit six size skill sky sleep slow small smart smell smile
smoke smooth snow soft soil sold soldier some song soon sorry sound south space speak
special speech speed spell spend spoke sport spot spread spring square stage stair stand
star start state station stay steel step stick still stone stood stop store storm story
straight strange stream street stretch strike string strong struggle student study
stupid subject such sudden sugar suit summer sun supply support sure surprise sweet
swim table tail take talk tall tape taste teach team tear teeth telephone tell ten tend
tent term terrible test than thank that their them then there these they thick thin
thing think third those thought three threw through throw thumb ticket tight till time
tiny tire today together told tomato tomorrow tonight tool tooth top total touch toward
town track trade train travel treat tree trial trip trouble true trust truth try tube
turn twice type uncle under understand unit until upon usual valley value various very
victory view village visit voice vote wait wake walk wall want war warm wash waste watch
water wave way we weak wear weather week weigh welcome well went were west wet wheel
when where whether which while white who whole whom whose why wide wife wild will win
wind window wing winter wire wise wish with within without woman wonder wood word wore
work world worry worth would wound wrap write wrote wrong wrote yard year yellow yes
yet you young zero zone zoo zipper
""".split())

FLAG_RE = re.compile(r'(?:flag|ctf|bctf|seccon|tjctf|picoctf)\s*\{[^}]{1,200}\}', re.I)
URL_RE = re.compile(r'https?://[^\s]{4,}', re.I)
EMAIL_RE = re.compile(r'[A-Za-z0-9._%+\-]{1,}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}')
DATE_RE = re.compile(r'\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4}|\d{4}/\d{2}/\d{2}')


def _has_email(s):
    for m in EMAIL_RE.finditer(s):
        em = m.group(0)
        local, _, _ = em.partition('@')
        if len(em) >= 9 and any(c.isalpha() for c in local):
            return True
    return False


def _is_jsonish(s):
    t = s.strip()
    if t[:1] in '[{' and t[-1:] in ']}':
        try:
            json.loads(t)
            return True
        except Exception:
            return False
    return False


# Common English letter bigrams - natural English text hits most of these,
# random printable garbage hits few.
COMMON_BIGRAMS = set("""
th he in er an re on at en nd ti es or te of ed is it al ar st nt to ng se ha as ou io le ve
co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el la ec no ta ei so us am mi nu
im pe mu na ge og ac sa ta il ef ut un ow ld
""".split())


# Scoring - real English sentences score high, printable garbage scores low
def score_bytes(b):
    if not b:
        return 0.0
    try:
        s = b.decode('utf-8')           # strict UTF-8 only - kills latin-1 garbage
    except Exception:
        return 0.0
    n = len(s)
    if n < 4:
        return 0.0
    printable = sum(1 for c in s if c.isprintable() or c in '\n\r\t')
    if printable / n < 0.90:
        return 0.0
    ascii_cnt = sum(1 for c in s if 0x20 <= ord(c) <= 0x7E or c in '\t\n\r')
    ascii_frac = ascii_cnt / n
    score = 28.0 * ascii_frac

    words = re.findall(r'[A-Za-z]{3,}', s)
    hits = [w.lower() for w in words if w.lower() in ENGLISH_WORDS]
    cov = len(hits) / max(1, len(words))
    score += min(50.0, len(hits) * 4.0)
    if len(words) >= 3 and cov >= 0.5:
        score += 30
    elif len(words) >= 3 and cov >= 0.3:
        score += 12

    letters = [c for c in s.lower() if 'a' <= c <= 'z']
    if len(letters) >= 4:
        pairs = list(zip(letters, letters[1:]))
        bh = sum(1 for a, b in pairs if a + b in COMMON_BIGRAMS)
        bigram = 40.0 * (bh / len(pairs))
        # English bigrams show up by chance in random printable junk; only
        # trust them when real dictionary words back them up.
        if not hits:
            bigram *= 0.25
        elif len(hits) == 1:
            bigram *= 0.6
        score += bigram

    if FLAG_RE.search(s):
        score += 80
    if URL_RE.search(s):
        score += 30
    if _has_email(s):
        score += 25
    if _is_jsonish(s):
        score += 20
    if DATE_RE.search(s):
        score += 15
    ss = s.strip()
    if ' ' in ss and len(hits) >= 3:
        score += 20
    if s.lower().startswith('flag') or s.lower().startswith('ctf'):
        score += 40
    if score > 0:
        score += min(10.0, len(ss) * 0.1)
    # suppress printable-but-not-English garbage
    has_structure = (FLAG_RE.search(s) or URL_RE.search(s) or _has_email(s)
                     or _is_jsonish(s) or DATE_RE.search(s))
    if not has_structure:
        if len(hits) < 2:
            score *= 0.35
        elif len(words) >= 4 and cov < 0.25:
            score *= 0.4
    return round(score, 1)


def nice(b):
    try:
        return b.decode('utf-8')
    except Exception:
        return b.decode('latin-1')


_PRINTABLE_TABLE = bytes(1 if (32 <= i <= 126 or i in (9, 10, 13)) else 0
                         for i in range(256))


def is_printable_bytes(b):
    if not b:
        return False
    ok = b.translate(_PRINTABLE_TABLE).count(b'\x01')
    return ok / len(b) >= 0.95
