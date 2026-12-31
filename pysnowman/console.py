from __future__ import annotations

import os
import sys

BANNER = [
    r"███████╗███╗   ██╗ ██████╗ ██╗    ██╗███╗   ███╗ █████╗ ███╗   ██╗",
    r"██╔════╝████╗  ██║██╔═══██╗██║    ██║████╗ ████║██╔══██╗████╗  ██║",
    r"███████╗██╔██╗ ██║██║   ██║██║ █╗ ██║██╔████╔██║███████║██╔██╗ ██║",
    r"╚════██║██║╚██╗██║██║   ██║██║███╗██║██║╚██╔╝██║██╔══██║██║╚██╗██║",
    r"███████║██║ ╚████║╚██████╔╝╚███╔███╔╝██║ ╚═╝ ██║██║  ██║██║ ╚████║",
    r"╚══════╝╚═╝  ╚═══╝ ╚═════╝  ╚══╝╚══╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝",
]

STOPS = [
    (0.00, (255, 77, 166)),
    (0.28, (214, 92, 255)),
    (0.55, (123, 108, 255)),
    (0.78, (64, 156, 255)),
    (1.00, (56, 214, 255)),
]


class Theme:
    def __init__(self, force_off: bool = False) -> None:
        self.color = (not force_off) and (
            sys.stdout.isatty()
            or os.environ.get("WT_SESSION")
            or os.environ.get("FORCE_COLOR")
            or os.name == "nt"
        )

    def rgb(self, r: int, g: int, b: int, text: str) -> str:
        if self.color:
            return f"\x1b[38;2;{r};{g};{b}m{text}\x1b[0m"
        return text

    def pink(self, text: str) -> str:
        return self.rgb(255, 77, 166, text)

    def violet(self, text: str) -> str:
        return self.rgb(168, 112, 255, text)

    def blue(self, text: str) -> str:
        return self.rgb(80, 168, 255, text)

    def cyan(self, text: str) -> str:
        return self.rgb(56, 214, 255, text)

    def dim(self, text: str) -> str:
        return self.rgb(140, 150, 170, text)

    def white(self, text: str) -> str:
        return self.rgb(235, 240, 255, text)

    def yellow(self, text: str) -> str:
        return self.rgb(255, 206, 92, text)

    def green(self, text: str) -> str:
        return self.rgb(80, 220, 160, text)


def prepare_console() -> None:
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass


def print_banner(theme: Theme) -> None:
    width = max(len(line) for line in BANNER)
    print()
    for line in BANNER:
        if theme.color:
            chars = []
            for i, ch in enumerate(line):
                r, g, b = gradient_at(i / max(width - 1, 1))
                chars.append(f"\x1b[38;2;{r};{g};{b}m{ch}")
            print("".join(chars) + "\x1b[0m")
        else:
            print(line)
    print(gradient_text(theme, "                 web technology fingerprint scanner"))
    print(theme.dim("                 authorized reconnaissance  ·  v0.2.0"))
    print()


def gradient_text(theme: Theme, text: str) -> str:
    if not theme.color:
        return text
    width = max(len(text) - 1, 1)
    out = []
    for i, ch in enumerate(text):
        r, g, b = gradient_at(i / width)
        out.append(f"\x1b[38;2;{r};{g};{b}m{ch}")
    return "".join(out) + "\x1b[0m"


def gradient_at(t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    for (t0, c0), (t1, c1) in zip(STOPS, STOPS[1:]):
        if t0 <= t <= t1:
            local = 0.0 if t1 == t0 else (t - t0) / (t1 - t0)
            return (
                lerp(c0[0], c1[0], local),
                lerp(c0[1], c1[1], local),
                lerp(c0[2], c1[2], local),
            )
    return STOPS[-1][1]


def lerp(a: int, b: int, t: float) -> int:
    return int(round(a + (b - a) * t))
