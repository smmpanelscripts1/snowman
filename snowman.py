#!/usr/bin/env python3
from __future__ import annotations

import argparse
import difflib
import json
import shlex
import sys
from pathlib import Path

from pysnowman.console import Theme, prepare_console, print_banner
from pysnowman.db import Database, load_database
from pysnowman.diff import diff_reports, load_report, print_diff
from pysnowman.engine import detect
from pysnowman.report import build_report, print_findings, print_human
from pysnowman.scan import DEFAULT_UA, ScanError, ScanOptions, is_plausible_target, scan_target

ROOT = Path(__file__).resolve().parent
MAX_THREADS = 256

# Map single-dash long flags such as -target to --target
SINGLE_DASH_LONG = {
    "-target": "--target",
    "-thread": "--thread",
    "-threads": "--thread",
    "-timeout": "--timeout",
    "-output": "--output",
    "-json": "--json",
    "-deep": "--deep",
    "-insecure": "--insecure",
    "-no-banner": "--no-banner",
    "-no-color": "--no-color",
    "-user-agent": "--user-agent",
    "-max-scripts": "--max-scripts",
    "-max-styles": "--max-styles",
    "-url": "--target",
    "-list": "--list",
    "-findings": "--findings",
    "-max-pages": "--max-pages",
    "-no-crawl": "--no-crawl",
    "-diff": "--diff",
}

REPL_COMMANDS = ("help", "scan", "findings", "diff", "exit", "quit")

HELP_COMMANDS = [
    ("scan -t <url> [options]", "Scan a target and print the technology fingerprint"),
    ("scan -l <file> [options]", "Scan every URL listed in a file"),
    ("<url>", "Shortcut for scan -t <url>"),
    ("findings", "Show the CVE-ready findings from the last scan"),
    ("diff <old.json> <new.json>", "Compare two saved scan reports"),
    ("help [topic]", "Show this help, or help scan / help flags"),
    ("exit, quit, q", "Leave the interactive console"),
]

HELP_FLAGS = [
    ("-t, -target, --target <url>", "Target URL or host. Required for a scan"),
    ("-u, -url, --url <url>", "Alias of -t / --target"),
    ("-th, -thread, --thread <n>", "Worker threads. Default 32, range 1-256"),
    ("-to, -timeout, --timeout <s>", "HTTP request timeout in seconds. Default 15"),
    ("-d, -deep, --deep", "Also request fingerprint probe paths"),
    ("-l, -list, --list <file>", "Scan every URL in a text file, one target per line"),
    ("-ms, -max-scripts, --max-scripts <n>", "How many JavaScript files to download. Default 16"),
    ("-mst, -max-styles, --max-styles <n>", "How many stylesheets to download. Default 8"),
    ("--max-pages <n>", "Same-origin pages to crawl. Default 8"),
    ("--no-crawl", "Scan only the first page"),
    ("--findings", "Print the findings list, including CVE-ready rows"),
    ("-ua, -user-agent, --user-agent <s>", "Custom HTTP User-Agent string"),
    ("-k, -insecure, --insecure", "Accept invalid or self-signed TLS certificates"),
    ("-j, -json, --json", "Print the full report as JSON"),
    ("-o, -output, --output <file>", "Write the JSON report to a file"),
    ("-nb, -no-banner, --no-banner", "Hide the banner at startup"),
    ("-nc, -no-color, --no-color", "Disable colored output"),
]

HELP_EXAMPLES = [
    "scan -t http://127.0.0.1:8080",
    "scan -t http://127.0.0.1:8080 -th 32 -d",
    "scan -target http://127.0.0.1:8080 -thread 16 -o report.json",
    "scan -l targets.txt -o batch.json",
    "findings",
    "diff old.json new.json",
    "http://127.0.0.1:8080",
    "scan -t https://example.com -j",
]


def _help_row(theme: Theme, left: str, right: str, width: int, paint) -> None:
    pad = " " * max(width - len(left), 2)
    print(f"  {paint(left)}{pad}{theme.white(right)}")


def print_help(theme: Theme, topic: str | None = None) -> None:
    topic_l = (topic or "").strip().lower()
    if topic_l in {"scan", "flags", "options", "commands", "examples", ""}:
        pass
    elif topic_l:
        print(f"snowman: no help topic '{topic}'")
        print("topics: scan, flags, commands, examples")
        return

    show_all = topic_l == ""
    print()
    print(theme.pink("snowman help") + theme.dim("  ·  web technology fingerprint scanner"))
    print(theme.dim("authorized reconnaissance only"))

    if show_all or topic_l == "commands":
        print()
        print(theme.pink("▸ commands"))
        width = max(len(item[0]) for item in HELP_COMMANDS) + 2
        for name, desc in HELP_COMMANDS:
            _help_row(theme, name, desc, width, theme.cyan)

    if show_all or topic_l in {"scan", "flags", "options"}:
        print()
        print(theme.pink("▸ scan"))
        print(f"  {theme.cyan('scan -t <url> [options]')}")
        print()
        print(theme.pink("▸ options"))
        width = max(len(item[0]) for item in HELP_FLAGS) + 2
        for name, desc in HELP_FLAGS:
            _help_row(theme, name, desc, width, theme.violet)

    if show_all or topic_l == "examples":
        print()
        print(theme.pink("▸ examples"))
        for example in HELP_EXAMPLES:
            print(f"  {theme.green(example)}")

    if show_all:
        print()
        print(theme.pink("▸ notes"))
        print(f"  {theme.white('Empty Enter stays in this console.')}")
        print(f"  {theme.white('Unknown words are commands, not scan targets.')}")
        print(f"  {theme.white('Ctrl+C interrupts a running scan and returns here.')}")
        print(f"  {theme.white('Use only on systems you own or are authorized to test.')}")
        print()
        print(theme.dim("try:  help scan    help flags    help examples"))
    print()


def normalize_argv(argv: list[str]) -> list[str]:
    out: list[str] = []
    for arg in argv:
        if arg in SINGLE_DASH_LONG:
            out.append(SINGLE_DASH_LONG[arg])
            continue
        matched = False
        for raw, canon in SINGLE_DASH_LONG.items():
            prefix = raw + "="
            if arg.startswith(prefix):
                out.append(canon + "=" + arg[len(prefix) :])
                matched = True
                break
        if not matched:
            out.append(arg)
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="snowman",
        description="Snowman — web technology fingerprint scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python snowman.py\n"
            "  python snowman.py -t http://127.0.0.1:8080 -th 32\n"
            "  python snowman.py -target http://127.0.0.1:8080 -thread 16 -d -o report.json\n"
            "  python snowman.py -l targets.txt -o batch.json\n"
            "  python snowman.py --diff old.json new.json"
        ),
    )
    parser.add_argument("url", nargs="?", help="Target URL")
    parser.add_argument("-t", "--target", dest="target", help="Target URL or host")
    parser.add_argument("-u", "--url", dest="url_flag", help="Alias of --target")
    parser.add_argument("-th", "--thread", dest="thread", type=int, default=32, help="Worker thread count (default: 32, max: 256)")
    parser.add_argument("-j", "--json", action="store_true", help="Print the full report as JSON")
    parser.add_argument("-o", "--output", help="Write the JSON report to a file")
    parser.add_argument("-nb", "--no-banner", action="store_true", help="Hide the banner")
    parser.add_argument("-nc", "--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("-to", "--timeout", type=float, default=15, help="HTTP timeout in seconds (default: 15)")
    parser.add_argument("-ua", "--user-agent", help="Custom HTTP User-Agent")
    parser.add_argument("-k", "--insecure", action="store_true", help="Accept invalid TLS certificates")
    parser.add_argument("-d", "--deep", action="store_true", help="Also request fingerprint probe paths")
    parser.add_argument("-ms", "--max-scripts", type=int, default=16, help="JavaScript files to download (default: 16)")
    parser.add_argument("-mst", "--max-styles", type=int, default=8, help="Stylesheets to download (default: 8)")
    parser.add_argument("-l", "--list", dest="list_file", help="Text file with one target URL per line")
    parser.add_argument("--max-pages", type=int, default=8, help="Same-origin pages to crawl (default: 8)")
    parser.add_argument("--no-crawl", action="store_true", help="Scan only the first page")
    parser.add_argument("--findings", action="store_true", help="Print findings, including CVE-ready rows")
    parser.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"), help="Compare two saved JSON reports")
    return parser


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    raw = sys.argv[1:] if argv is None else argv
    return build_parser().parse_args(normalize_argv(raw))


def clamp_threads(value: int) -> int:
    if value < 1:
        return 1
    return min(value, MAX_THREADS)


def target_from_args(args: argparse.Namespace) -> str | None:
    return args.target or args.url_flag or args.url


def load_targets(path: str) -> list[str]:
    file_path = Path(path)
    if not file_path.exists():
        raise ValueError(f"target list not found: {path}")
    targets = []
    for raw in file_path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not is_plausible_target(line):
            raise ValueError(f"invalid target URL: {line}")
        targets.append(line)
    if not targets:
        raise ValueError(f"target list is empty: {path}")
    return targets


def make_options(args: argparse.Namespace, threads: int) -> ScanOptions:
    return ScanOptions(
        timeout=args.timeout,
        user_agent=args.user_agent or DEFAULT_UA,
        insecure=args.insecure,
        deep=args.deep,
        max_scripts=args.max_scripts,
        max_styles=args.max_styles,
        threads=threads,
        crawl=not args.no_crawl,
        max_pages=max(1, args.max_pages),
    )


def scan_one(target: str, args: argparse.Namespace, db: Database, theme: Theme) -> dict:
    threads = clamp_threads(args.thread)
    if not args.json:
        print(theme.dim(f"scanning {target}"))
        print(theme.dim(f"threads: {threads}"))

    probe_paths = [
        path
        for tech in db.technologies
        for path, _pattern in tech.probe
        if path.startswith("/")
    ]
    data = scan_target(target, make_options(args, threads), probe_paths)
    if not args.json:
        for note in data.notes:
            print(theme.yellow(note))
    techs = detect(db, data, threads=threads)
    return build_report(data, techs), data, techs


def run_scan(args: argparse.Namespace, db: Database, theme: Theme, emit: bool = True) -> dict:
    target = target_from_args(args)
    if not target:
        raise ValueError("target URL is required")
    if not is_plausible_target(target):
        raise ValueError(f"invalid target URL: {target}")

    report, data, techs = scan_one(target, args, db, theme)

    if emit:
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        elif args.findings:
            print(json.dumps(report["findings"], indent=2, ensure_ascii=False))
        else:
            print_human(theme, data, techs, len(db.technologies))

        if args.output:
            Path(args.output).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            if not args.json:
                print(theme.green(f"wrote {args.output}"))
    return report


def run_batch(args: argparse.Namespace, db: Database, theme: Theme) -> list[dict]:
    targets = load_targets(args.list_file)
    reports = []
    for index, target in enumerate(targets, start=1):
        if not args.json:
            print(theme.violet(f"[{index}/{len(targets)}]"))
        child = argparse.Namespace(**{
            **vars(args),
            "target": target,
            "url": None,
            "url_flag": None,
            "output": None,
            "list_file": None,
        })
        reports.append(run_scan(child, db, theme, emit=not args.json))
        if not args.json:
            print()
    if args.output:
        Path(args.output).write_text(json.dumps(reports, indent=2, ensure_ascii=False), encoding="utf-8")
        if not args.json:
            print(theme.green(f"wrote {args.output}"))
    if args.json:
        print(json.dumps(reports, indent=2, ensure_ascii=False))
    return reports


def run_diff(old_path: str, new_path: str, theme: Theme, as_json: bool = False) -> dict:
    result = diff_reports(load_report(old_path), load_report(new_path))
    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print_diff(theme, result)
    return result


def repl(theme: Theme, db: Database) -> int:
    print(theme.dim("interactive console  ·  type help or exit"))
    print()
    last_report: dict | None = None
    while True:
        try:
            line = input(theme.pink("snowman> ")).strip()
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print()
            continue

        if not line:
            continue

        lowered = line.lower()
        if lowered in {"exit", "quit", "q"}:
            return 0
        if lowered in {"help", "?"} or lowered.startswith("help "):
            topic = None if lowered in {"help", "?"} else line.split(None, 1)[1]
            print_help(theme, topic)
            continue

        try:
            tokens = shlex.split(line, posix=False)
        except ValueError as exc:
            print(f"snowman: {exc}")
            continue

        if not tokens:
            continue

        head = tokens[0]
        head_l = head.lower()
        if head_l in {"-h", "--help", "-help"}:
            print_help(theme)
            continue
        if head_l == "findings":
            if not last_report:
                print("snowman: no scan yet")
            else:
                print_findings(theme, last_report.get("findings") or [])
            print()
            continue
        if head_l == "diff":
            if len(tokens) != 3:
                print("snowman: diff requires two report files")
                print("example: diff old.json new.json")
                continue
            try:
                run_diff(tokens[1], tokens[2], theme)
            except Exception as exc:
                print(f"snowman: {exc}")
            print()
            continue
        if head_l == "scan":
            tokens = tokens[1:]
            if tokens and tokens[0].lower() in {"-h", "--help", "-help"}:
                print_help(theme, "scan")
                continue
        elif is_plausible_target(head):
            tokens = ["-t", head, *tokens[1:]]
        elif head.startswith("-"):
            pass
        else:
            suggestion = difflib.get_close_matches(head_l, REPL_COMMANDS, n=1, cutoff=0.6)
            print(f"snowman: unknown command '{head}'")
            if suggestion:
                print(f"did you mean {suggestion[0]}?")
            print("type help for commands")
            continue

        if not tokens:
            print("snowman: scan requires a target URL")
            print("example: scan -t http://127.0.0.1:8080")
            continue

        if not tokens[0].startswith("-") and is_plausible_target(tokens[0]):
            tokens = ["-t", tokens[0], *tokens[1:]]

        try:
            args = parse_args(tokens)
            if args.diff:
                run_diff(args.diff[0], args.diff[1], theme, as_json=args.json)
                continue
            if args.list_file:
                reports = run_batch(args, db, theme)
                last_report = reports[-1] if reports else last_report
                continue
            target = target_from_args(args)
            if not target:
                print("snowman: target URL is required")
                continue
            if not is_plausible_target(target):
                print(f"snowman: invalid target URL: {target}")
                continue
            last_report = run_scan(args, db, theme)
        except SystemExit:
            print("snowman: invalid command, type help")
        except KeyboardInterrupt:
            print("\nsnowman: scan interrupted")
        except (ScanError, ValueError) as exc:
            print(f"snowman: {exc}")
        except Exception as exc:
            print(f"snowman: {exc}")
        print()


def main() -> int:
    prepare_console()
    args = parse_args()
    theme = Theme(force_off=args.no_color or args.json)
    oneshot = bool(args.diff or args.list_file or target_from_args(args))

    try:
        if args.diff:
            run_diff(args.diff[0], args.diff[1], theme, as_json=args.json)
            return 0

        if not args.json and not args.no_banner:
            print_banner(theme)

        if oneshot and not args.list_file:
            target = target_from_args(args)
            if not target:
                raise SystemExit("target URL is required")
            if not is_plausible_target(target):
                raise ValueError(f"invalid target URL: {target}")

        if not args.json:
            print(theme.dim("loading technology fingerprint database..."))
        db = load_database(ROOT / "fingerprints")
        if not args.json:
            print(theme.dim(f"loaded {len(db.technologies)} technology fingerprints"))

        if args.list_file:
            run_batch(args, db, theme)
            return 0
        if oneshot:
            run_scan(args, db, theme)
            return 0

        if args.json:
            raise SystemExit("target URL is required")
        return repl(theme, db)
    except KeyboardInterrupt:
        print("\nsnowman: interrupted", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"snowman: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
