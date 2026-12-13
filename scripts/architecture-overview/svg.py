"""Tiny SVG helper for the architecture diagrams (theme classes live in the HTML CSS)."""
from html import escape as esc

DASH7 = ' stroke-dasharray="7 5"'
DASH6 = ' stroke-dasharray="6 4"'

class Svg:
    def __init__(self, w, h, label):
        self.w, self.h, self.label, self.parts = w, h, label, []
    def raw(self, s): self.parts.append(s)
    def box(self, x, y, w, h, title, sub=None, sub2=None, c="blue", big=False, dash=False):
        if sub2 in ("gray","blue","green","amber","violet","teal","red"): c, sub2 = sub2, None
        ty = y + (h/2 - (9 if sub else 0) - (9 if sub2 else 0)) + 5
        self.raw(f'<rect class="bx c-{c}"{DASH6 if dash else ""} x="{x}" y="{y}" width="{w}" height="{h}" rx="12"/>')
        self.raw(f'<text class="t1" x="{x+w/2}" y="{ty}" text-anchor="middle">{esc(title)}</text>')
        if sub: self.raw(f'<text class="t2" x="{x+w/2}" y="{ty+19}" text-anchor="middle">{esc(sub)}</text>')
        if sub2: self.raw(f'<text class="t2" x="{x+w/2}" y="{ty+37}" text-anchor="middle">{esc(sub2)}</text>')
    def group(self, x, y, w, h, title, c="gray"):
        self.raw(f'<rect class="grp g-{c}" x="{x}" y="{y}" width="{w}" height="{h}" rx="16"/>')
        self.raw(f'<text class="tg g-{c}t" x="{x+w-14}" y="{y+22}" text-anchor="start">{esc(title)}</text>')
    def text(self, x, y, s, cls="t2", anchor="middle"):
        self.raw(f'<text class="{cls}" x="{x}" y="{y}" text-anchor="{anchor}">{esc(s)}</text>')
    def arrow(self, pts, label=None, c="gray", dash=False, both=False, lx=None, ly=None):
        d = "M" + " L".join(f"{x},{y}" for x, y in pts)
        me = f' marker-end="url(#ah-{c})"'
        ms = f' marker-start="url(#as-{c})"' if both else ""
        self.raw(f'<path class="ar a-{c}"{DASH7 if dash else ""} d="{d}" fill="none"{me}{ms}/>')
        if label:
            if lx is None:
                (x1, y1), (x2, y2) = pts[len(pts)//2-1], pts[len(pts)//2]
                lx, ly = (x1+x2)/2, (y1+y2)/2 - 7
            self.raw(f'<text class="tl" x="{lx}" y="{ly}" text-anchor="middle">{esc(label)}</text>')
    def render(self):
        defs = ""
        for c in ("gray","blue","green","amber","violet","teal","red"):
            defs += (f'<marker id="ah-{c}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0 L10,5 L0,10 z" class="mk m-{c}"/></marker>'
                     f'<marker id="as-{c}" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" class="mk m-{c}"/></marker>')
        return (f'<svg class="dg" viewBox="0 0 {self.w} {self.h}" role="img" aria-label="{esc(self.label)}" xmlns="http://www.w3.org/2000/svg">'
                f'<defs>{defs}</defs>{"".join(self.parts)}</svg>')
