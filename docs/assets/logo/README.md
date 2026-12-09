# The callgate logo

The mark is a ring with one opening and a diamond in that opening. The ring is the gate: one way through. The diamond is a decision, as in a flowchart: every call meets one before it passes. The ring also reads as a "c".

| File | Use |
|---|---|
| `callgate-logo.svg`, `callgate-logo-dark.svg` | Mark and wordmark, for light and dark backgrounds |
| `callgate-mark.svg`, `callgate-mark-dark.svg` | The mark alone, where space is tight |
| `callgate-icon.svg`, `callgate-icon-512.png` | The mark on a dark rounded square: app icons, avatars, favicons |
| `callgate-social-1280x640.png` | Social preview card |

## Colours

| Name | Hex | Where |
|---|---|---|
| Ink | `#0E1116` | The ring and wordmark on light backgrounds; the icon's background |
| Paper | `#F4F6F8` | The ring and wordmark on dark backgrounds |
| Signal | `#FF5A1F` | The diamond only |

## Rules

- Keep clear space of half the mark's height around the logo.
- Do not recolour the diamond, stretch the logo, or set the wordmark in a font: its letters are drawn paths.
- In Markdown, use a `<picture>` element with the dark variant for `prefers-color-scheme: dark`, as the top-level README does.

## Changing it

`gen.py` writes every SVG here. It has no dependencies: `python3 gen.py` in this directory. The PNGs are rendered from the SVGs with `rsvg-convert`.
