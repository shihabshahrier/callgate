# Generates the callgate mark and wordmark as plain SVG (no fonts: every letter is a drawn path).
INK_L, INK_D, ACC = "#0E1116", "#F4F6F8", "#FF5A1F"
SW = 9  # wordmark stroke

def mark(ink):
    return (f'<path d="M 96.8 41.1 A 40 40 0 1 0 96.8 86.9" fill="none" stroke="{ink}" stroke-width="16"/>'
            f'<rect x="93" y="53" width="22" height="22" rx="3" transform="rotate(45 104 64)" fill="{ACC}"/>')

def word(ink):
    p = []
    def c(cx):  p.append(f"M {cx+15.3} 67.1 A 20 20 0 1 0 {cx+15.3} 92.9")
    def a(cx):  p.append(f"M {cx+20} 80 A 20 20 0 1 0 {cx-20} 80 A 20 20 0 1 0 {cx+20} 80 M {cx+20} 60 V 100")
    def l(x):   p.append(f"M {x} 36 V 100")
    def g(cx):  p.append(f"M {cx+20} 80 A 20 20 0 1 0 {cx-20} 80 A 20 20 0 1 0 {cx+20} 80 M {cx+20} 60 V 106 A 20 20 0 0 1 {cx-12.9} 121.3")
    def t(x):   p.append(f"M {x} 40 V 100 M {x-12} 60 H {x+14}")
    def e(cx):  p.append(f"M {cx-20} 80 H {cx+20} A 20 20 0 1 0 {cx+15.3} 92.9")
    c(24); a(78.5); l(119.5); l(140.5); g(181.5); a(241.5); t(284.5); e(333.5)
    return f'<path d="{" ".join(p)}" fill="none" stroke="{ink}" stroke-width="{SW}" stroke-linecap="round" stroke-linejoin="round"/>'

def svg(w, h, body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="{title}">'
            f'<title>{title}</title>{body}</svg>\n')

def lockup(ink):
    return f'<g transform="translate(0 13) scale(0.8)">{mark(ink)}</g><g transform="translate(122 8.2) scale(0.82)">{word(ink)}</g>'

out = {
 "callgate-mark.svg":        svg(128, 128, mark(INK_L), "callgate"),
 "callgate-mark-dark.svg":   svg(128, 128, mark(INK_D), "callgate"),
 "callgate-logo.svg":        svg(424, 128, lockup(INK_L), "callgate"),
 "callgate-logo-dark.svg":   svg(424, 128, lockup(INK_D), "callgate"),
 "callgate-icon.svg":        svg(128, 128, f'<rect width="128" height="128" rx="28" fill="{INK_L}"/><g transform="translate(16 16) scale(0.75)">{mark(INK_D)}</g>', "callgate"),
}
for name, text in out.items():
    open(name, "w").write(text)
