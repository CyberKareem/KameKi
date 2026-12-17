"""Canvas-level layout engine for the kameKi VA PDF deliverables.

Mirrors the Clone Systems house style: A4 landscape, CONFIDENTIAL footer left,
'Page N of M' right, grey section banners, thin rules.
"""
import os

import branding

from reportlab.lib.colors import Color, HexColor, black, white
from reportlab.lib.utils import ImageReader
from reportlab.lib.pagesizes import A4, landscape
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as rl_canvas

PAGE_W, PAGE_H = landscape(A4)          # 841.89 x 595.28
MARGIN_L = 34
MARGIN_R = 34
MARGIN_T = 40
MARGIN_B = 42
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R

_HERE = os.path.dirname(os.path.abspath(__file__))

# 2026 rebrand. The wordmark is near-black with a blue shield and shipped on a
# solid white ground, which assets/ejabi-logo-2026.png lifts to transparency.
# It therefore needs a LIGHT cover ground, the inverse of the retired red-on-
# dark mark, so the cover band below is white with a blue rule rather than a
# dark slab.
# Supplied by the operator, or absent. See branding.py.
LOGO_PATH = branding.LOGO
LOGO_W = 176.0
LOGO_TOP_MARGIN = 30.0
HEADER_H = 232.0

# Segoe UI is not redistributable and is not present on build hosts. Selawik is
# Microsoft's own metric-compatible substitute for it (identical 2048 upm,
# 2027/-431 ascent and descent, 1434 cap height), published under the SIL Open
# Font License 1.1, which permits embedding in a PDF. assets/fonts/ carries the
# licence text. Selawik ships no italic, so the italic face maps to Light: the
# generator only uses it for small muted captions, where weight and colour carry
# the same "aside" signal that a slant would.
_FONT_FILES = {
    'Selawik': 'selawk.ttf',
    'Selawik-Bold': 'selawkb.ttf',
    'Selawik-Semibold': 'selawksb.ttf',
    'Selawik-Light': 'selawkl.ttf',
}


def _register_fonts():
    """Register Selawik, falling back to Helvetica if the files are absent."""
    try:
        for name, fn in _FONT_FILES.items():
            path = os.path.join(_HERE, 'assets', 'fonts', fn)
            if not os.path.exists(path):
                raise FileNotFoundError(path)
            pdfmetrics.registerFont(TTFont(name, path))
        pdfmetrics.registerFontFamily(
            'Selawik', normal='Selawik', bold='Selawik-Bold',
            italic='Selawik-Light', boldItalic='Selawik-Bold')
        return 'Selawik', 'Selawik-Bold', 'Selawik-Light', 'Selawik-Semibold'
    except Exception:
        return ('Helvetica', 'Helvetica-Bold', 'Helvetica-Oblique',
                'Helvetica-Bold')


FONT, FONT_B, FONT_O, FONT_SB = _register_fonts()
FONT_IS_BRAND = FONT == 'Selawik'

# Sampled from the 2026 wordmark: #0A0E1A is 11.0% of its pixels and #2851FF
# is 6.4%. Everything that was teal (#22485a) is now brand black, and the blue
# is the single accent.
BRAND_BLACK = HexColor(branding.BRAND_DARK)
BRAND_BLUE = HexColor(branding.BRAND_ACCENT)
ACCENT = BRAND_BLUE

INK = BRAND_BLACK
MUTED = HexColor('#5A6372')
RULE = HexColor('#C9CEDA')
BAND = HexColor('#EEF1F8')
BAND_DK = BRAND_BLACK
SEV = {
    'HIGH': HexColor('#b3261e'),
    'MEDIUM': HexColor('#b06000'),
    'LOW': BRAND_BLUE,
}

CONTACT_EMAIL = branding.CONTACT_EMAIL
FIRM = branding.FIRM
# The cover closes with a route back to the firm rather than an individual
# byline. No assessor name appears in the deliverables or in their metadata.
CONTACT_LEAD = branding.CONTACT_LEAD


def sw(text, font, size):
    return pdfmetrics.stringWidth(text, font, size)


def wrap(text, font, size, width):
    """Greedy word wrap that also breaks over-long tokens. Honours newlines."""
    if text is None:
        return ['']
    out = []
    for para in str(text).replace('\r', '').split('\n'):
        para = para.rstrip()
        if not para:
            out.append('')
            continue
        line = ''
        for word in para.split(' '):
            while sw(word, font, size) > width and len(word) > 1:
                cut = len(word)
                while cut > 1 and sw(word[:cut], font, size) > width:
                    cut -= 1
                if line:
                    out.append(line)
                    line = ''
                out.append(word[:cut])
                word = word[cut:]
            probe = word if not line else line + ' ' + word
            if sw(probe, font, size) <= width:
                line = probe
            else:
                if line:
                    out.append(line)
                line = word
        out.append(line)
    return out or ['']


class DeferredCanvas(rl_canvas.Canvas):
    """Buffers pages so the footer can print 'Page N of M' with a real M."""

    def __init__(self, *args, **kwargs):
        self._owner = kwargs.pop('owner')
        super().__init__(*args, **kwargs)
        self._pages = []

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        content_total = sum(1 for i in range(len(self._pages))
                            if self._owner.kinds[i] == 'content')
        n = 0
        for i, state in enumerate(self._pages):
            self.__dict__.update(state)
            if self._owner.kinds[i] == 'content':
                n += 1
                self._owner.footer(n, content_total)
            super().showPage()
        super().save()


class Report:
    """Paginated canvas with a deferred total-page-count footer."""

    def __init__(self, path, title, org, audited, confidential='CONFIDENTIAL'):
        self.path = path
        self.title = title
        self.org = org
        self.audited = audited
        self.confidential = confidential
        self.kinds = []                 # per emitted page: 'cover' | 'content'
        self.c = DeferredCanvas(path, pagesize=(PAGE_W, PAGE_H),
                                pageCompression=1, owner=self)
        self.c.setTitle(f'{org} - {title}')
        self.c.setAuthor(FIRM or 'kameKi')
        self.c.setSubject(f'{org} Vulnerability Assessment')
        self.c.setCreator(f'{FIRM} ({CONTACT_EMAIL})'.strip() if FIRM or CONTACT_EMAIL else 'kameKi')
        self.page = 0
        self.y = PAGE_H - MARGIN_T
        self._running_head = None
        self._started = False

    # ---------------------------------------------------------------- pages
    def cover(self):
        c = self.c
        cx = PAGE_W / 2
        # Light cover ground. The 2026 wordmark is near-black, so the band that
        # used to be a dark slab is now white, closed by a blue brand rule.
        c.setFillColor(white)
        c.rect(0, PAGE_H - HEADER_H, PAGE_W, HEADER_H, stroke=0, fill=1)
        c.setFillColor(ACCENT)
        c.rect(0, PAGE_H - HEADER_H, PAGE_W, 3.0, stroke=0, fill=1)
        self._logo()
        c.setFillColor(BRAND_BLACK)
        c.setFont(FONT_B, 34)
        c.drawCentredString(cx, PAGE_H - 165, self.title)
        c.setFillColor(ACCENT)
        c.setFont(FONT_SB if FONT_IS_BRAND else FONT, 21)
        c.drawCentredString(cx, PAGE_H - 200, self.org)
        c.setFillColor(MUTED)
        c.setFont(FONT, 12)
        c.drawCentredString(cx, PAGE_H - 262, f'Audited on {self.audited}')
        self._badge(cx, PAGE_H - 292, self.confidential,
                    FONT_B, 11, SEV['HIGH'], centred=True)
        # One centred line in two colours, so the address carries the brand
        # accent. drawCentredString would centre each segment on its own, so
        # the pair is measured and drawn from a computed left edge instead.
        # Only drawn when the operator has configured an address. An
        # unbranded report should not carry an empty invitation to contact
        # nobody, and a stray "contact us at" with nothing after it reads as
        # a rendering fault.
        if CONTACT_EMAIL:
            size = 9.5
            lead_w = sw(CONTACT_LEAD, FONT, size)
            mail_w = sw(CONTACT_EMAIL, FONT_B, size)
            x = cx - (lead_w + mail_w) / 2.0
            c.setFont(FONT, size)
            c.setFillColor(MUTED)
            c.drawString(x, MARGIN_B + 10, CONTACT_LEAD)
            c.setFont(FONT_B, size)
            c.setFillColor(ACCENT)
            c.drawString(x + lead_w, MARGIN_B + 10, CONTACT_EMAIL)
        elif FIRM:
            c.setFont(FONT, 9.5)
            c.setFillColor(MUTED)
            c.drawCentredString(cx, MARGIN_B + 10, FIRM)
        c.showPage()
        self.kinds.append('cover')
        self.y = PAGE_H - MARGIN_T

    def _logo(self):
        """Draw the assessor mark in the top right of the cover."""
        if not os.path.exists(LOGO_PATH):
            return
        try:
            img = ImageReader(LOGO_PATH)
            iw, ih = img.getSize()
        except Exception:
            return
        h = LOGO_W * ih / float(iw)
        self.c.drawImage(img, PAGE_W - MARGIN_R - LOGO_W,
                         PAGE_H - LOGO_TOP_MARGIN - h, width=LOGO_W, height=h,
                         mask='auto', preserveAspectRatio=True, anchor='ne')

    def _new_page(self):
        self.c.showPage()
        self.kinds.append('content')
        self.page += 1
        self.y = PAGE_H - MARGIN_T
        if self._running_head:
            self._draw_running_head(self._running_head)

    def _open(self):
        if not self._started:
            self._started = True
            self.page = 1
            self.y = PAGE_H - MARGIN_T
            if self._running_head:
                self._draw_running_head(self._running_head)

    def ensure(self, h):
        if not self._started:
            self._open()
            return
        if self.y - h < MARGIN_B + 14:
            self._new_page()

    def finish(self):
        if self._started:
            self.c.showPage()
            self.kinds.append('content')
        self.c.save()

    # --------------------------------------------------------------- chrome
    def _badge(self, x, y, text, font, size, bg, fg=white, centred=False):
        """Text on a filled, padded rectangle. Returns the rectangle's width.

        x is the left edge, or the centre line when centred is set. y is the
        text baseline, and the rectangle is placed around it rather than from
        it, so a badge drops into an existing drawString without moving the
        line it sits on.
        """
        pad_x, pad_y = size * 0.55, size * 0.34
        w = sw(text, font, size) + 2 * pad_x
        h = size + 2 * pad_y
        x0 = x - w / 2.0 if centred else x
        c = self.c
        c.setFillColor(bg)
        c.rect(x0, y - pad_y - size * 0.22, w, h, stroke=0, fill=1)
        c.setFillColor(fg)
        c.setFont(font, size)
        c.drawString(x0 + pad_x, y, text)
        return w

    def footer(self, page_no, total):
        c = self.c
        c.setStrokeColor(RULE)
        c.setLineWidth(0.4)
        c.line(MARGIN_L, MARGIN_B + 4, PAGE_W - MARGIN_R, MARGIN_B + 4)
        self._badge(MARGIN_L, MARGIN_B - 6, self.confidential,
                    FONT_B, 7.5, SEV['HIGH'])
        c.setFont(FONT, 7.5)
        c.setFillColor(MUTED)
        c.drawRightString(PAGE_W - MARGIN_R, MARGIN_B - 6,
                          f'Page {page_no} of {total}')

    def _draw_running_head(self, text):
        c = self.c
        c.setFont(FONT_B, 10.5)
        c.setFillColor(BAND_DK)
        c.drawString(MARGIN_L, self.y - 10, text)
        c.setStrokeColor(RULE)
        c.setLineWidth(0.6)
        c.line(MARGIN_L, self.y - 16, PAGE_W - MARGIN_R, self.y - 16)
        self.y -= 26

    def running_head(self, text):
        """Register a header that prints at the top of CONTINUATION pages only."""
        self._running_head = text

    def clear_running_head(self):
        self._running_head = None

    # ------------------------------------------------------------ elements
    def h1(self, text):
        self.ensure(34)
        c = self.c
        c.setFillColor(BAND)
        c.rect(MARGIN_L, self.y - 20, CONTENT_W, 22, stroke=0, fill=1)
        c.setFillColor(BAND_DK)
        c.setFont(FONT_B, 12)
        c.drawString(MARGIN_L + 8, self.y - 14, text)
        self.y -= 32

    def h2(self, text):
        self.ensure(24)
        self.c.setFillColor(BAND_DK)
        self.c.setFont(FONT_B, 10)
        self.c.drawString(MARGIN_L, self.y - 10, text)
        self.y -= 20

    def para(self, text, size=8.6, font=FONT, color=INK, indent=0, lead=None,
             width=None):
        lead = lead or size + 3.2
        width = width or (CONTENT_W - indent)
        lines = wrap(text, font, size, width)
        self.c.setFont(font, size)
        self.c.setFillColor(color)
        for ln in lines:
            self.ensure(lead)
            self.c.setFont(font, size)
            self.c.setFillColor(color)
            self.c.drawString(MARGIN_L + indent, self.y - size, ln)
            self.y -= lead
        return lines

    def gap(self, h=8):
        self.y -= h

    def kv_block(self, pairs, key_w=150, size=8.6):
        """Left-aligned label / wrapped value rows (Part 1 Scan Information)."""
        for k, v in pairs:
            vlines = wrap(v, FONT, size, CONTENT_W - key_w - 8)
            need = max(len(vlines), 1) * (size + 3.2) + 5
            self.ensure(need)
            y0 = self.y
            self.c.setFont(FONT_B, size)
            self.c.setFillColor(INK)
            self.c.drawString(MARGIN_L, y0 - size, k)
            self.c.setFont(FONT, size)
            for i, ln in enumerate(vlines):
                self.c.drawString(MARGIN_L + key_w, y0 - size - i * (size + 3.2), ln)
            self.y = y0 - len(vlines) * (size + 3.2) - 5

    def table(self, headers, rows, widths, aligns=None, size=8.0,
              header_size=8.0, row_colors=None, zebra=True):
        """Paginated table with a repeating header row."""
        aligns = aligns or ['l'] * len(headers)
        pad = 5
        lead = size + 2.6

        def draw_header():
            self.ensure(20 + 2 * (size + 2.6) + 6)
            c = self.c
            # Brand blue header row, white type. White on #2851FF is about
            # 6.6:1, so it clears WCAG AA at this size, and the band repeats
            # on every page a long table spills onto.
            c.setFillColor(ACCENT)
            c.rect(MARGIN_L, self.y - 15, sum(widths), 17, stroke=0, fill=1)
            c.setFont(FONT_B, header_size)
            c.setFillColor(white)
            x = MARGIN_L
            for h, w, a in zip(headers, widths, aligns):
                if a == 'r':
                    c.drawRightString(x + w - pad, self.y - 11, h)
                elif a == 'c':
                    c.drawCentredString(x + w / 2, self.y - 11, h)
                else:
                    c.drawString(x + pad, self.y - 11, h)
                x += w
            self.y -= 20

        self._open()
        draw_header()
        last_page = self.page
        for ridx, row in enumerate(rows):
            cells = [wrap(str(v if v is not None else ''), FONT, size, w - 2 * pad)
                     for v, w in zip(row, widths)]
            h = max(len(cl) for cl in cells) * lead + 4
            if self.y - h < MARGIN_B + 14:
                self._new_page()
                draw_header()
            if self.page != last_page:
                last_page = self.page
            c = self.c
            if zebra and ridx % 2 == 1:
                c.setFillColor(HexColor('#f7f9fb'))
                c.rect(MARGIN_L, self.y - h + 2, sum(widths), h, stroke=0, fill=1)
            y0 = self.y
            x = MARGIN_L
            for ci, (cl, w, a) in enumerate(zip(cells, widths, aligns)):
                col = INK
                if row_colors and row_colors(ridx, ci) is not None:
                    col = row_colors(ridx, ci)
                c.setFillColor(col)
                c.setFont(FONT, size)
                for i, ln in enumerate(cl):
                    yy = y0 - size - i * lead
                    if a == 'r':
                        c.drawRightString(x + w - pad, yy, ln)
                    elif a == 'c':
                        c.drawCentredString(x + w / 2, yy, ln)
                    else:
                        c.drawString(x + pad, yy, ln)
                x += w
            self.y = y0 - h
            c.setStrokeColor(RULE)
            c.setLineWidth(0.25)
            c.line(MARGIN_L, self.y + 2, MARGIN_L + sum(widths), self.y + 2)
        self.gap(6)

    def stat_cards(self, cards):
        """cards = [(title, [(label, value), ...]), ...] laid out side by side."""
        n = len(cards)
        gapx = 14
        w = (CONTENT_W - gapx * (n - 1)) / n
        rows = max(len(items) for _t, items in cards)
        h = 30 + rows * 15 + 10
        self.ensure(h + 8)
        y0 = self.y
        c = self.c
        for i, (title, items) in enumerate(cards):
            x = MARGIN_L + i * (w + gapx)
            c.setStrokeColor(RULE)
            c.setLineWidth(0.6)
            c.setFillColor(HexColor('#fbfcfd'))
            c.rect(x, y0 - h, w, h, stroke=1, fill=1)
            c.setFillColor(BAND_DK)
            c.setFont(FONT_B, 9.5)
            c.drawString(x + 9, y0 - 17, title)
            c.setStrokeColor(RULE)
            c.line(x + 9, y0 - 22, x + w - 9, y0 - 22)
            yy = y0 - 36
            for label, value in items:
                c.setFont(FONT, 8.4)
                c.setFillColor(MUTED)
                c.drawString(x + 9, yy, str(label))
                c.setFont(FONT_B, 8.8)
                c.setFillColor(INK)
                c.drawRightString(x + w - 9, yy, str(value))
                yy -= 15
        self.y = y0 - h - 10

    def severity_bar(self, high, medium, low):
        total = max(high + medium + low, 1)
        self.ensure(46)
        c = self.c
        y0 = self.y
        bar_h = 15
        x = MARGIN_L
        for count, col, name in ((high, SEV['HIGH'], 'High'),
                                 (medium, SEV['MEDIUM'], 'Medium'),
                                 (low, SEV['LOW'], 'Low')):
            w = CONTENT_W * count / total
            if w > 0:
                c.setFillColor(col)
                c.rect(x, y0 - bar_h, w, bar_h, stroke=0, fill=1)
                if w > 42:
                    c.setFillColor(white)
                    c.setFont(FONT_B, 8)
                    c.drawCentredString(x + w / 2, y0 - bar_h + 4.5, f'{name} {count}')
            x += w
        self.y = y0 - bar_h - 12
