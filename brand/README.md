# AEGIS brand

<p><img src="logo/aegis-horizontal.svg" alt="AEGIS" height="56"></p>

**A Greek meander**: the key pattern of Athena's world, owner of the aegis. The way to the centre is never a straight line, and that path is what AEGIS keeps. Bronze on obsidian sets it apart from the blue, green and padlocks of the secrets category.

This folder is the single source of AEGIS's identity. Use these files as they are; do not redraw, re-space or
recolour them. Full guidelines: [guidelines.pdf](guidelines.pdf).

## Logo and app icon

The **logo** (`logo/`) is a flat vector: one or two flat colours, no effects. It must hold at 16 px and in one colour.
The **app icon** (`app-icon/`) is a separate artwork for the Dock, the taskbar and launchers. It may use depth, light and
glass. Never use the app icon as a logo, and never add the app icon's effects to the logo.

| Use | File |
|---|---|
| Light background | `logo/aegis-horizontal.svg` · `png/aegis-horizontal-1200.png` |
| Dark background | `logo/aegis-horizontal-dark.svg` · `png/aegis-horizontal-dark-1200.png` |
| One colour | `logo/aegis-horizontal-black.svg` · `logo/aegis-horizontal-white.svg` |
| Stacked | `logo/aegis-vertical.svg` · `logo/aegis-vertical-dark.svg` |
| Symbol only | `logo/aegis-symbol.svg` (and `-dark`, `-black`, `-white`) |
| 16–24 px | `logo/aegis-symbol-small.svg` · `logo/aegis-symbol-small-dark.svg` · `web/favicon.svg` (adapts to dark mode) |
| Wordmark only | `logo/aegis-wordmark.svg` · `logo/aegis-wordmark-white.svg` |
| macOS | `app-icon/AppIcon.icns` |
| Windows | `app-icon/aegis.ico` |
| Linux | `app-icon/linux/<size>/apps/aegis.png` (hicolor) · `app-icon/linux/scalable/apps/aegis.svg` |
| Web | `web/favicon.svg` · `web/favicon.ico` · `web/apple-touch-icon.png` · `web/icon-192.png` · `web/icon-512.png` |
| Social | `social/github-social-preview.png` (1280×640) · `social/og-image.png` (1200×630) |

## Clear space and minimum size

- Clear space on every side: **one cap height** of the wordmark.
- Smallest horizontal logo: **24 px** tall on screen, **8 mm** in print. Below that, use the symbol.
- Smallest symbol: **16 px**, using `aegis-symbol-small.svg` where it exists.

## Colour

| Role | HEX | RGB | Use |
|---|---|---|---|
| Aegis bronze | `#A9733A` | 169, 115, 58 | The symbol on light grounds. |
| Bronze, on dark | `#D2A064` | 210, 160, 100 | The symbol on dark grounds. |
| Obsidian | `#14110E` | 20, 17, 14 | Wordmark on light; the dark ground. |
| Parchment | `#F4EFE6` | 244, 239, 230 | Wordmark on dark grounds. |

Bronze is a brand colour, not an interface colour: amber means "attention" in the app.

## Typography

The wordmark is **Archivo** (wdth 125 · wght 520 · tracking +160), outlined into paths. Archivo is licensed under the
[SIL Open Font License 1.1](https://openfontlicense.org/), which allows its use in a logo. Use Archivo (text cut, width 100)
for brand documents. Product interfaces use the system font through PRISM UI.

## Do not

- Do not close the meander into rings: the path is one line.
- Do not rotate or mirror it; the spiral enters from the lower left.
- Do not use the full meander below 24 px: use `aegis-symbol-small.svg`, one and a half turns.
- Do not stretch, rotate, outline or add effects to the logo, or place it on a ground with less than 3:1 contrast.

## Ecosystem

AEGIS is one of four products that share a construction: one 100-unit grid, angles of 0/30/45/90°, solid shapes
with no strokes, Archivo wordmarks and one app-icon material. FORJEN, MOTIVE, AEGIS and PRISM UI each keep their
identity in their own repository.
