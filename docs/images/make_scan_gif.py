"""Makes scan.gif: the real output of the scanner on the two examples, shortened. Needs Pillow and the DejaVu fonts."""
import re
import subprocess
import sys
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
FONTS = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono%s.ttf"
FONT, BOLD = (ImageFont.truetype(FONTS % name, 22) for name in ("", "-Bold"))
COLUMNS, ROWS, LINE, MARGIN, BAR = 96, 23, 31, 30, 44
SIZE = (round(COLUMNS * FONT.getlength("x")) + 2 * MARGIN, ROWS * LINE + 2 * MARGIN + BAR)
TEXT, DIM, BACK, TOP = "#e8eef6", "#8b98a9", "#0f1722", "#1c2838"
COLORS = {"ALLOWED": "#ff7b72", "CRITICAL": "#ff7b72", "ASKS": "#79c0ff", "BLOCKED": "#7ee2a8", "NO FINDINGS": "#7ee2a8"}
MARK = re.compile(r"\b(%s)\b" % "|".join(COLORS))


def scan(example):
    output = subprocess.run([sys.executable, str(ROOT / "agent_scan.py"), str(ROOT / "examples" / example)],
                            capture_output=True, encoding="utf-8", check=True).stdout
    # Without the version, so that the image does not get old with each release
    return re.sub(r"^agent-scan [\d.]+", "agent-scan", output).splitlines()


def block(lines, start, size=None):
    """The lines from the one that starts with `start` to the next empty one, or only `size` of them."""
    first = next(i for i, line in enumerate(lines) if line.startswith(start))
    end = lines.index("", first)
    return lines[first:end] if size is None or first + size >= end else lines[first:first + size] + ["  …"]


def wrap(lines):
    for line in lines:
        # What does not fit in a line goes below its own text, not below the state
        indent = " " * (13 if re.match(r"  [A-Z]+ ", line) else len(line) - len(line.lstrip()))
        yield from textwrap.wrap(line, COLUMNS, subsequent_indent=indent, break_on_hyphens=False) or [""]


def draw(lines, cursor=False):
    image = Image.new("RGB", SIZE, BACK)
    pen = ImageDraw.Draw(image)
    pen.rectangle((0, 0, SIZE[0], BAR), fill=TOP)
    for i, color in enumerate(("#ff7b72", "#e3b341", "#56c786")):
        pen.ellipse((MARGIN + i * 26, 15, MARGIN + 14 + i * 26, 29), fill=color)
    for row, line in enumerate(lines):
        x, y = MARGIN, BAR + MARGIN + row * LINE
        strong = line.startswith(("$", "■", "[", "Total", "agent-scan"))
        for piece in MARK.split(line):
            pen.text((x, y), piece, font=BOLD if strong or piece in COLORS else FONT,
                     fill=COLORS.get(piece, DIM if piece.strip() == "…" else TEXT))
            x += FONT.getlength(piece)
        if cursor and row == len(lines) - 1:
            pen.rectangle((x + 2, y + 2, x + 13, y + 26), fill=TEXT)
    return image


def main():
    bad, good = scan("vulnerable"), scan("secure")
    finding = [line for line in block(bad, "[CRITICAL] EXF-001 Claude Code:") if "Related controls" not in line]
    scenes = [
        ("vulnerable", [[bad[0], ""], block(bad, "■ Claude Code", 7) + [""], finding + ["  …", ""], [bad[-1]]], 7000),
        ("secure", [[good[0], ""], block(good, "■ Claude Code") + [""], block(good, "■ opencode") + ["  …", ""], [good[-1]]], 5000),
    ]
    frames = []
    for example, parts, rest in scenes:
        command = f"$ python3 agent_scan.py examples/{example}"
        frames += [(draw([command[:n]], True), 60) for n in range(2, len(command) + 1, 3)]
        frames.append((draw([command], True), 500))
        shown = [command]
        for part in parts:
            shown += wrap(part)
            if len(shown) > ROWS:
                sys.exit(f"{example}: {len(shown)} lines do not fit in {ROWS}")
            frames.append((draw(shown), 1200))
        frames[-1] = (frames[-1][0], rest)
    # One palette for all the frames, from the two that stay longer
    sample = Image.new("RGB", (SIZE[0], SIZE[1] * 2))
    for i, image in enumerate(image for image, time in frames if time >= 5000):
        sample.paste(image, (0, i * SIZE[1]))
    palette = sample.quantize(64, method=Image.Quantize.MAXCOVERAGE)
    images = [image.quantize(palette=palette, dither=Image.Dither.NONE) for image, _ in frames]
    images[0].save(HERE / "scan.gif", save_all=True, append_images=images[1:], duration=[t for _, t in frames], loop=0, optimize=True)


if __name__ == "__main__":
    main()
