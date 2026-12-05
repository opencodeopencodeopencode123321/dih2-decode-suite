import queue
import threading
import time
import tkinter as tk
from tkinter import ttk, scrolledtext
import tkinter.font as tkfont

from .decoder import Decoder
from .constants import TABS

BG = '#0b0e14'
PANEL = '#0f1117'
TEXT = '#e2e8f0'
GREEN = '#4ade80'
AMBER = '#f59e0b'
CYAN = '#22d3ee'
RED = '#f87171'
DIM = '#64748b'

_UI_FONT = ('Segoe UI', 10)


def mono_font(size):
    try:
        f = tkfont.nametofont('TkFixedFont')
        return (f.actual('family'), size)
    except Exception:
        return ('Courier', size)


def _safe(text, limit=0):
    """Sanitize text for Tk widgets: NUL bytes raise a fatal TclError."""
    s = str(text).replace('\x00', '\\x00')
    if limit and len(s) > limit:
        s = s[:limit]
    return s

POPUP_DEFS = [
    ('Formats', 'base64 / hex / base85 / compress / text encodings'),
    ('Byte Ciphers', 'xor / rot / byte transforms'),
    ('Crack', 'vigenere / substitution / transposition'),
    ('Password', 'AES / ChaCha20 / stream ciphers with your key'),
    ('Heavy', 'argon2id / scrypt / PBKDF2 KDFs'),
    ('Sweep', 'A-Z password sweep (live progress)'),
]


class LivePopup:
    def __init__(self, root, name, desc, pos, size=None, on_close=None):
        self.root = root
        self.name = name
        self.on_close = on_close
        self.closed = False
        self.colors = (GREEN, AMBER, CYAN, RED, DIM, TEXT)
        top = tk.Toplevel(root)
        self.top = top
        top.title(name)
        top.configure(bg=PANEL)
        top.attributes('-topmost', True)
        w, h = size if size else (top.winfo_screenwidth() // 3,
                                  top.winfo_screenheight() // 2)
        top.geometry('%dx%d+%d+%d' % (w, h, pos[0], pos[1]))
        top.protocol('WM_DELETE_WINDOW', self.close)

        hdr = tk.Frame(top, bg=PANEL)
        hdr.pack(fill='x', padx=10, pady=(8, 2))
        tk.Label(hdr, text=name, font=('Segoe UI', 13, 'bold'),
                 fg=CYAN, bg=PANEL).pack(side='left')
        tk.Label(hdr, text=desc, font=('Segoe UI', 9),
                 fg=DIM, bg=PANEL).pack(side='left', padx=10)
        tk.Button(hdr, text='x', command=self.close, relief='flat',
                  fg=DIM, bg=PANEL, activebackground=RED,
                  activeforeground=RED, width=2).pack(side='right')

        self.log = tk.Text(top, bg=BG, fg=TEXT, insertbackground=TEXT,
                           font=mono_font(9), wrap='none', relief='flat',
                           highlightthickness=0, state='disabled')
        self.log.pack(fill='both', expand=True, padx=6, pady=2)
        for c in self.colors:
            self.log.tag_config(c, foreground=c)
        self.status_lbl = tk.Label(top, text='running...', anchor='w',
                                   fg=AMBER, bg=PANEL, font=('Segoe UI', 9))
        self.status_lbl.pack(fill='x', padx=10, pady=(0, 6))

    def say(self, text, color=None):
        if self.closed or not text:
            return
        safe_text = _safe(text)
        self.log.config(state='normal')
        if color in self.colors:
            self.log.insert('end', safe_text + '\n', color)
        else:
            self.log.insert('end', safe_text + '\n')
        try:
            if int(self.log.index('end-1c').split('.')[0]) > 1500:
                self.log.delete('1.0', '200.0')
        except Exception:
            pass
        self.log.see('end')
        self.log.config(state='disabled')

    def set_status(self, text):
        if not self.closed:
            self.status_lbl.config(text=text)

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            for c in self.colors:
                try:
                    self.log.tag_delete(c)
                except Exception:
                    pass
            self.log.delete('1.0', 'end')
        except Exception:
            pass
        try:
            self.top.destroy()
        except Exception:
            pass
        if self.on_close:
            try:
                self.on_close(self.name)
            except Exception:
                pass

    def schedule_close(self, ms):
        self.root.after(ms, self.close)


class App:
    def __init__(self, root):
        self.root = root
        root.title('Universal Decoder v3')
        root.geometry('940x780')

        top = ttk.Frame(root, padding=8)
        top.pack(fill='x')

        ttk.Label(top, text='Encoded string:').grid(row=0, column=0, sticky='w')
        self.in_text = scrolledtext.ScrolledText(top, height=6, width=100, font=mono_font(10))
        self.in_text.grid(row=1, column=0, columnspan=3, sticky='ew')

        ttk.Label(top, text='Password (optional):').grid(row=2, column=0, sticky='w', pady=(6, 0))
        self.pw_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.pw_var, width=40).grid(row=2, column=1, sticky='w', pady=(6, 0))

        opts = ttk.Frame(top, padding=(0, 6, 0, 0))
        opts.grid(row=3, column=0, columnspan=3, sticky='w')
        self.wl_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text='Try common word list', variable=self.wl_var).pack(side='left')
        self.hv_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text='Heavy KDFs (Argon2id/scrypt/PBKDF2-100k)', variable=self.hv_var).pack(side='left')
        ttk.Label(opts, text='  A-Z sweep max length:').pack(side='left')
        self.sweep_var = tk.StringVar(value='4')
        ttk.Spinbox(opts, from_=0, to=8, width=3, textvariable=self.sweep_var).pack(side='left')

        btns = ttk.Frame(top, padding=(0, 6, 0, 0))
        btns.grid(row=4, column=0, columnspan=3, sticky='w')
        self.decode_btn = ttk.Button(btns, text='Decode', command=self.start_decode)
        self.decode_btn.pack(side='left')
        self.stop_btn = ttk.Button(btns, text='Stop', command=self.stop, state='disabled')
        self.stop_btn.pack(side='left', padx=6)
        ttk.Button(btns, text='Copy result', command=self.copy_result).pack(side='left', padx=6)
        ttk.Button(btns, text='Paste', command=self.paste).pack(side='left', padx=6)
        ttk.Button(btns, text='Clear', command=self.clear).pack(side='left', padx=6)

        self.notebook = ttk.Notebook(root, padding=(8, 4))
        self.notebook.pack(fill='both', expand=True)
        self.lists = {}
        self.tab_data = {}
        for name in TABS:
            tab = ttk.Frame(self.notebook)
            self.notebook.add(tab, text=name)
            lb = tk.Listbox(tab, font=mono_font(9))
            lb.pack(side='left', fill='both', expand=True)
            sc = ttk.Scrollbar(tab, orient='vertical', command=lb.yview)
            sc.pack(side='right', fill='y')
            lb.config(yscrollcommand=sc.set)
            lb.bind('<<ListboxSelect>>',
                    lambda e, n=name: self.on_select(n))
            self.lists[name] = lb
            self.tab_data[name] = []

        self.detail = scrolledtext.ScrolledText(root, height=7, font=mono_font(10),
                                                state='disabled')
        self.detail.pack(fill='x', padx=8, pady=8)

        self.status = ttk.Label(root, text='Ready', anchor='w', relief='sunken')
        self.status.pack(fill='x', side='bottom')

        self.queue = queue.Queue()
        self.worker = None
        self.stop_evt = threading.Event()
        self.dirty = set()
        self._last_refresh = 0.0
        self.selected = None
        self.running = False
        self.popups = {}
        self.popup_best = {}
        self.popup_done = set()
        self.root.after(120, self._poll)

    def start_decode(self):
        text = self.in_text.get('1.0', 'end').strip()
        if not text:
            self._set_status('Nothing to decode.')
            return
        try:
            maxs = int(self.sweep_var.get())
        except Exception:
            maxs = 4
        pw = self.pw_var.get().strip() or None
        wl = self.wl_var.get()
        hv = self.hv_var.get()
        self._make_popups()
        self.stop_evt.clear()
        self.running = True
        for name in TABS:
            self.lists[name].delete(0, 'end')
            self.tab_data[name] = []
        self._set_detail('')
        self.decode_btn.config(state='disabled')
        self.stop_btn.config(state='normal')
        self.worker = threading.Thread(
            target=self._work, args=(text, pw, maxs, wl, hv), daemon=True)
        self.worker.start()

    def _work(self, text, pw, maxs, wl, hv):
        dec = Decoder(text, pw, maxs, wl, hv,
                      self.stop_evt, lambda m: self.queue.put(('status', m)),
                      self.queue)
        try:
            dec.run()
        except Exception as e:
            self.queue.put(('status', 'ERROR: %s' % e))
            self.queue.put(('done', None))

    def _refresh(self, name, top=400):
        lb = self.lists[name]
        data = self.tab_data[name]
        lb.delete(0, 'end')
        for s, m, t in data[:top]:
            one = _safe(t, 72).replace('\n', ' ')
            lb.insert('end', '%6.0f  %-38s  %s' % (s, m[:36], one))

    def _refresh_best(self):
        merged = []
        for name in TABS:
            if name == 'Best':
                continue
            merged.extend(self.tab_data[name])
        merged.sort(key=lambda r: -r[0])
        self.tab_data['Best'] = merged[:400]
        self._refresh('Best')

    def _poll(self):
        try:
            for _ in range(100):
                try:
                    kind, payload = self.queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    self._handle_event(kind, payload)
                except Exception:
                    import traceback
                    traceback.print_exc()
            if self.dirty and self.running:
                now = time.time()
                if now - self._last_refresh >= 0.15:
                    self._last_refresh = now
                    for name in list(self.dirty):
                        self.dirty.discard(name)
                        if name != 'Best':
                            try:
                                self._refresh(name)
                            except Exception:
                                pass
                    try:
                        self._refresh_best()
                    except Exception:
                        pass
        finally:
            self.root.after(120, self._poll)

    def _handle_event(self, kind, payload):
        if kind == 'status':
            self.status.config(text=payload)
            self._popup_status(payload)
        elif kind == 'result':
            name, s, m, t = payload
            replaced = False
            for i, (ss, mm, tt) in enumerate(self.tab_data[name]):
                if tt == t:
                    if s > ss:
                        self.tab_data[name][i] = (s, m, t)
                    replaced = True
                    break
            if not replaced:
                self.tab_data[name].append((s, m, t))
            if len(self.tab_data[name]) > 5000:
                self.tab_data[name] = sorted(
                    self.tab_data[name], key=lambda r: -r[0])[:5000]
            self.dirty.add(name)
            self._popup_line(name, s, m, t)
        elif kind == 'attempt':
            self._popup_attempt(payload[0], payload[1])
        elif kind == 'worker_done':
            self._popup_done(payload)
        elif kind == 'done':
            for pname in [n for n in POPUP_DEFS if n[0] not in self.popup_done]:
                self._popup_done(pname[0])
            for p in list(self.popups.values()):
                if not p.closed:
                    p.schedule_close(2200)
            for name in TABS:
                if name != 'Best':
                    self.tab_data[name].sort(key=lambda r: -r[0])
            self._refresh_best()
            for name in TABS:
                if name != 'Best':
                    self._refresh(name)
            self.running = False
            self.decode_btn.config(state='normal')
            self.stop_btn.config(state='disabled')
            self.status.config(text='Done. Best result is at the top of the Best tab.')

    def on_select(self, name):
        sel = self.lists[name].curselection()
        if not sel:
            return
        i = sel[0]
        data = self.tab_data[name]
        if i < len(data):
            _, method, text = data[i]
            self.selected = text
            self._set_detail('[%s]\n\n%s' % (method, text))

    def copy_result(self):
        if self.selected:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.selected)

    def paste(self):
        try:
            self.in_text.delete('1.0', 'end')
            self.in_text.insert('1.0', self.root.clipboard_get())
        except Exception:
            pass

    def clear(self):
        self.in_text.delete('1.0', 'end')
        self.pw_var.set('')
        self._set_detail('')
        for name in TABS:
            self.lists[name].delete(0, 'end')
            self.tab_data[name] = []
        self.selected = None
        self._set_status('Cleared.')

    def stop(self):
        self.stop_evt.set()
        self._set_status('Stopping...')

    def _set_status(self, s):
        self.status.config(text=s)

    def _set_detail(self, s):
        self.detail.config(state='normal')
        self.detail.delete('1.0', 'end')
        self.detail.insert('1.0', _safe(s))
        self.detail.config(state='disabled')

    # ---------------- live popups ----------------
    def _make_popups(self):
        for p in list(self.popups.values()):
            p.close()
        self.popups = {}
        self.popup_best = {}
        self.popup_done = set()
        cw = self.root.winfo_screenwidth()
        ch = self.root.winfo_screenheight()
        margin = 6
        ncols = 3
        pw = (cw - (ncols + 1) * margin) // ncols
        while ncols > 1 and pw < 120:
            ncols -= 1
            pw = (cw - (ncols + 1) * margin) // ncols
        ph = (ch - 3 * margin) // 2
        for i, (name, desc) in enumerate(POPUP_DEFS):
            col = i % ncols
            row = i // ncols
            pos = (margin + col * (pw + margin), margin + row * (ph + margin))
            p = LivePopup(self.root, name, desc, pos, (pw, ph),
                          on_close=lambda n: self.popups.pop(n, None))
            self.popups[name] = p

    def _popup_line(self, name, s, m, t):
        p = self.popups.get(name)
        if not p or p.closed:
            return
        if s > self.popup_best.get(name, (0, ''))[0]:
            self.popup_best[name] = (s, t)
        one = t.replace('\n', ' ')[:70]
        if s >= 80:
            p.say('[%3.0f] %-38s FOUND: %s' % (s, m[:36], one), GREEN)
        elif s >= 30:
            p.say('[%3.0f] %-38s %s' % (s, m[:36], one), CYAN)
        else:
            p.say('[%3.0f] %-38s %s' % (s, m[:36], one), DIM)

    def _popup_attempt(self, name, note):
        p = self.popups.get(name)
        if not p or p.closed:
            return
        p.say('  try: ' + note[:90], DIM)

    def _popup_done(self, name):
        p = self.popups.get(name)
        if not p or p.closed:
            return
        self.popup_done.add(name)
        s, t = self.popup_best.get(name, (0, ''))
        if t:
            p.say('DONE - best: %s' % t.replace('\n', ' ')[:70], GREEN)
        else:
            p.say('DONE - no readable result', RED)
        p.set_status('finished')

    def _popup_status(self, msg):
        low = msg.lower()
        if 'sweep' in low or 'trying:' in msg:
            target = 'Sweep'
        elif 'heavy' in low or 'argon2' in low or 'scrypt' in low:
            target = 'Heavy'
        elif 'password' in low or 'word list' in low or 'wordlist' in low:
            target = 'Password'
        elif 'crack' in low:
            target = 'Crack'
        else:
            return
        p = self.popups.get(target)
        if p and not p.closed:
            p.say('  ' + msg, DIM)
            p.set_status(msg)


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()
