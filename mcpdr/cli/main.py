from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Callable, TextIO
from urllib.parse import urlsplit

from mcpdr import __version__
from mcpdr.connectors import CONNECTORS, ConnectorError, EndpointCollector, QueryConnector, create_connector
from mcpdr.connectors.crowdstrike import CrowdStrikeConnector
from mcpdr.core.config import ConfigError, load_config
from mcpdr.core.credentials import CredentialError, CredentialStore, MemoryCredentials
from mcpdr.core.harnesses import PLATFORMS, all_process_names, load_harnesses
from mcpdr.core.parsers.mcp_config import is_loopback_host
from mcpdr.core.pipeline import (
    StageFailed,
    StageReport,
    run_audit,
    run_collect,
    run_probe,
    run_scout,
    shortlist_hosts,
)
from mcpdr.core.prober import Prober, ProbeSettings
from mcpdr.core.redaction import redact_text
from mcpdr.core.reporters import csv_reporter, json_reporter, markdown_reporter, summarize
from mcpdr.core.schema import CandidateEndpoint, HostRecord, RunState, SchemaError

from . import banner
from .demo import DemoUnavailable, run_demo
from .files import load_state, save_state, write_private
from .local_collector import LocalCollector, local_host
from .setup_wizard import SetupWizard

DEFAULT_STATE = "run.json"
BANNER_COMMANDS = frozenset(("setup", "demo", "scan"))
EXPECTED_ERRORS = (
    ConnectorError,
    StageFailed,
    SchemaError,
    ConfigError,
    CredentialError,
    DemoUnavailable,
    OSError,
)


class UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    show_banner = False

    def print_help(self, file: TextIO | None = None) -> None:
        if self.show_banner and "--no-banner" not in sys.argv:
            banner.show()
        super().print_help(file)


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def warn(report: StageReport) -> None:
    for warning in report.warnings:
        log(f"warning: {redact_text(warning)}")


def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _positive_float(text: str) -> float:
    value = float(text)
    if not 0 < value < 10_000:
        raise argparse.ArgumentTypeError("must be a positive number")
    return value


def _connector(args: argparse.Namespace, config: dict[str, Any]) -> QueryConnector:
    if args.mock_url:
        if not is_loopback_host(urlsplit(args.mock_url).hostname):
            raise UsageError("--mock-url must point to this machine")
        credentials = {"cs_client_id": "demo-client-id", "cs_client_secret": "demo-client-secret"}
        return CrowdStrikeConnector({"base_url": args.mock_url}, MemoryCredentials(credentials))
    return create_connector(args.siem or config["siem"], config, CredentialStore())


def _prober(args: argparse.Namespace, config: dict[str, Any]) -> Prober:
    defaults = config["probe"]
    return Prober(
        ProbeSettings(
            rate=args.rate or float(defaults["rate_limit_rps"]),
            timeout=args.timeout or float(defaults["timeout_seconds"]),
            workers=args.workers or int(defaults["max_workers"]),
            scope="public" if args.include_public else "private",
        )
    )


def _render(state: RunState, output_format: str, inventory: bool) -> str:
    if inventory:
        if output_format != "csv":
            raise UsageError("--inventory needs --format csv")
        return csv_reporter.render_inventory(state)
    renderers: dict[str, Callable[[RunState], str]] = {
        "csv": csv_reporter.render_findings,
        "md": markdown_reporter.render,
        "json": json_reporter.render,
    }
    return renderers[output_format](state)


def _emit(text: str, output: str | None) -> None:
    if output:
        write_private(Path(output), text)
        log(f"wrote {output}")
    else:
        sys.stdout.write(text)


def _days(args: argparse.Namespace, config: dict[str, Any]) -> int:
    return args.days or int(config["default_lookback_days"])


def _probe_line(report: StageReport) -> str:
    counts = report.counts
    return (
        f"{counts.get('mcp', 0)} unauthenticated MCP, {counts.get('auth_required', 0)} protected, "
        f"{counts.get('not_mcp', 0)} not MCP, {counts.get('unreachable', 0)} unreachable, "
        f"{counts.get('skipped', 0)} out of scope"
    )


def cmd_setup(_: argparse.Namespace) -> int:
    try:
        return 0 if SetupWizard().run() else 1
    except EOFError:
        raise UsageError("setup needs an interactive terminal") from None


def cmd_scout(args: argparse.Namespace) -> int:
    config = load_config()
    connector = _connector(args, config)
    state = RunState.new(connector.name)
    warn(run_scout(state, connector, _days(args, config), log))
    save_state(state, Path(args.state))
    explicit = sum(process.match_reason == "explicit_mcp" for process in state.processes)
    print(f"Hosts shortlisted:    {len(state.hosts)}")
    print(f"Explicit MCP:         {explicit}")
    print(f"AI client children:   {len(state.processes) - explicit}")
    print(f"Candidate endpoints:  {len(state.candidate_endpoints)}")
    print(f"Saved {args.state}; next: mcpdr collect --from-state {args.state}")
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    source_path = Path(args.from_state) if args.from_state else None
    target = Path(args.state or args.from_state or DEFAULT_STATE)
    if source_path:
        state = load_state(source_path)
    else:
        state = load_state(target) if target.exists() else RunState.new()
    if args.local:
        local = LocalCollector()
        report = run_collect(state, local, [local_host()], "local_config", log)
        report.warnings += [f"could not read {path}" for path in local.unreadable]
    else:
        config = load_config()
        connector = _connector(args, config)
        if not isinstance(connector, EndpointCollector):
            raise UsageError(f"{connector.display_name} has no endpoint collection; run collect --local on each host")
        hosts: list[HostRecord]
        if args.host:
            hosts = [connector.find_host(args.host)] if isinstance(connector, CrowdStrikeConnector) else []
        else:
            if not source_path and not target.exists():
                raise UsageError("nothing to collect from; pass --local, --host NAME or --from-state FILE")
            hosts = shortlist_hosts(state, args.max_hosts)
        report = run_collect(state, connector, hosts, "rtr_config", log)
    warn(report)
    run_audit(state)
    save_state(state, target)
    print(f"Hosts read:     {report.counts['hosts']}")
    print(f"Config files:   {report.counts['configs']}")
    print(f"MCP servers:    {report.counts['servers']}")
    print(f"Findings:       {len(state.findings)}")
    print(f"Saved {target}; next: mcpdr probe --from-state {target}, then mcpdr report --state {target}")
    return 0


def parse_target(line: str) -> CandidateEndpoint:
    text = line.strip()
    try:
        parts = urlsplit(text if "://" in text else f"//{text}")
        host, port = parts.hostname, parts.port
    except ValueError:
        raise UsageError(f"invalid target {redact_text(text)!r}") from None
    if not host or parts.scheme not in ("", "http", "https"):
        raise UsageError(f"invalid target {redact_text(text)!r}; use a URL or host:port")
    if parts.scheme and (parts.path.strip("/") or parts.query):
        return CandidateEndpoint(url=text, host=host, port=port, scheme=parts.scheme, source="manual")
    if not port and not parts.scheme:
        raise UsageError(f"target {text!r} needs a port")
    default = 443 if parts.scheme == "https" else 80
    return CandidateEndpoint(url=None, host=host, port=port or default, scheme=parts.scheme or "http", source="manual")


def cmd_probe(args: argparse.Namespace) -> int:
    target = Path(args.state or args.from_state or DEFAULT_STATE)
    if args.targets:
        state = load_state(target) if target.exists() else RunState.new()
        scope = RunState.new()
        for line in Path(args.targets).read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                endpoint = parse_target(line)
                if not scope.add_endpoint(endpoint):
                    log("warning: skipped a target that repeats another or carries a credential")
                state.add_endpoint(endpoint)
        endpoints = scope.candidate_endpoints
    else:
        state = load_state(Path(args.from_state or DEFAULT_STATE))
        endpoints = state.candidate_endpoints
    everything, state.candidate_endpoints = state.candidate_endpoints, endpoints
    report = run_probe(state, _prober(args, load_config()), log)
    state.candidate_endpoints = everything
    run_audit(state)
    save_state(state, target)
    print(f"Probed {len(endpoints)} endpoints: {_probe_line(report)}")
    print(f"Saved {target}; next: mcpdr report --state {target}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    state = run_audit(load_state(Path(args.state)))
    _emit(_render(state, args.format, args.inventory), args.output)
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    config = load_config()
    connector = _connector(args, config)
    state = RunState.new(connector.name)
    warn(run_scout(state, connector, _days(args, config), log))
    if args.skip_rtr:
        log("collect: skipped")
    elif isinstance(connector, EndpointCollector) and connector.config.get("rtr_enabled", True):
        warn(run_collect(state, connector, shortlist_hosts(state, args.max_hosts), "rtr_config", log))
    else:
        log(f"collect: not available for {connector.display_name}")
    if args.skip_probe:
        log("probe: skipped")
    else:
        log(f"probe: {_probe_line(run_probe(state, _prober(args, config), log))}")
    run_audit(state)
    if args.state:
        save_state(state, Path(args.state))
    _emit(_render(state, args.format, args.inventory), args.output)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    state = run_demo(log)
    if args.state:
        save_state(state, Path(args.state))
    summary = summarize(state)
    log(f"demo: {summary['mcp_servers']} MCP servers, {summary['findings']} findings\n")
    _emit(_render(state, args.format, args.inventory), args.output)
    return 0


def cmd_harnesses(_: argparse.Namespace) -> int:
    for harness in load_harnesses():
        print(f"{harness['display_name']} ({harness['id']})")
        print(f"  processes: {', '.join(harness['process_names'])}")
        for platform in PLATFORMS:
            for path in harness["config_paths"].get(platform, []):
                print(f"  {platform + ':':<9} {path}")
    return 0


def cmd_queries(args: argparse.Namespace) -> int:
    config = load_config()
    days = _days(args, config)
    for name in [args.siem] if args.siem else list(CONNECTORS):
        connector = create_connector(name, {}, MemoryCredentials({}))
        for kind, query in connector.build_queries(days, all_process_names()).items():
            print(f"===== {connector.display_name}: {kind} =====\n{query}\n")
    return 0


def _add_siem(parser: argparse.ArgumentParser, days: bool = True) -> None:
    if days:
        parser.add_argument("--days", type=_positive_int, help="lookback window in days")
    parser.add_argument("--siem", choices=list(CONNECTORS), help="override the configured SIEM")
    parser.add_argument("--mock-url", metavar="URL", help="use a local mock Falcon API instead of a real one")


def _add_probe(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--rate", type=_positive_float, help="requests per second across all workers (default 5)")
    parser.add_argument("--timeout", type=_positive_float, help="seconds to wait per connection (default 4)")
    parser.add_argument("--workers", type=_positive_int, help="concurrent probes (default 5)")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--allow-private-only",
        dest="include_public",
        action="store_false",
        default=False,
        help="probe only private and loopback addresses (default)",
    )
    scope.add_argument("--include-public", action="store_true", help="also probe public addresses")


def _add_report(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=("md", "csv", "json"), default="md", help="report format (default md)")
    parser.add_argument("--inventory", action="store_true", help="with --format csv, list servers instead of findings")
    parser.add_argument("-o", "--output", metavar="PATH", help="write the report to a file instead of stdout")


def build_parser() -> argparse.ArgumentParser:
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--no-banner", action="store_true", default=argparse.SUPPRESS, help="hide the banner")
    parser = _Parser(
        prog="mcpdr",
        description="Find and audit shadow MCP servers across a fleet, read-only.",
        epilog=(
            "examples:\n"
            "  mcpdr demo                              run full local mock demo\n"
            "  mcpdr setup                             configure SIEM + OS credential store\n"
            "  mcpdr queries --siem crowdstrike        print CrowdStrike CQL queries\n"
            "  mcpdr collect --local && mcpdr report   audit this machine only\n"
            "  mcpdr scan --days 7 -o audit.csv --format csv\n\n"
            "run 'mcpdr <command> --help' for command-specific flags."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        parents=[shared],
    )
    parser.show_banner = True
    parser.add_argument("--version", action="version", version=f"mcpdr {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="command", parser_class=argparse.ArgumentParser)

    def command(name: str, handler: Callable[[argparse.Namespace], int], summary: str) -> argparse.ArgumentParser:
        created = commands.add_parser(name, help=summary, description=summary, parents=[shared])
        created.set_defaults(handler=handler)
        return created

    command("setup", cmd_setup, "choose a SIEM, store credentials and test the connection")

    scout = command("scout", cmd_scout, "query the SIEM for MCP activity")
    _add_siem(scout)
    scout.add_argument("--state", "--state-file", default=DEFAULT_STATE, metavar="FILE", help="where to save the run")

    collect = command("collect", cmd_collect, "read MCP config files from shortlisted hosts or this machine")
    origin = collect.add_mutually_exclusive_group()
    origin.add_argument("--from-state", metavar="FILE", help="collect from the hosts shortlisted in a run file")
    origin.add_argument("--host", metavar="NAME", help="collect from one named host")
    origin.add_argument("--local", action="store_true", help="collect from this machine")
    collect.add_argument("--max-hosts", type=_positive_int, default=25, help="most hosts to contact (default 25)")
    collect.add_argument("--state", "--state-file", metavar="FILE", help="where to save the run")
    _add_siem(collect, days=False)

    probe = command("probe", cmd_probe, "send a read-only MCP handshake to candidate endpoints")
    origin = probe.add_mutually_exclusive_group()
    origin.add_argument("--from-state", metavar="FILE", help="probe the endpoints in a run file")
    origin.add_argument("--targets", metavar="FILE", help="probe URLs or host:port lines from a file")
    probe.add_argument("--state", "--state-file", metavar="FILE", help="where to save the run")
    _add_probe(probe)

    report = command("report", cmd_report, "audit a run file and write a report")
    report.add_argument("--state", "--state-file", default=DEFAULT_STATE, metavar="FILE", help="run file to audit")
    _add_report(report)

    scan = command("scan", cmd_scan, "run scout, collect, probe and report in one go")
    _add_siem(scan)
    scan.add_argument("--skip-rtr", action="store_true", help="do not collect configs from endpoints")
    scan.add_argument("--skip-probe", action="store_true", help="do not contact candidate endpoints")
    scan.add_argument("--max-hosts", type=_positive_int, default=25, help="most hosts to contact (default 25)")
    scan.add_argument("--state", "--state-file", metavar="FILE", help="also save the run")
    _add_probe(scan)
    _add_report(scan)

    demo = command("demo", cmd_demo, "run the whole funnel against local mock servers")
    demo.add_argument("--state", "--state-file", metavar="FILE", help="also save the run")
    _add_report(demo)

    harnesses = command("harnesses", cmd_harnesses, "list supported AI clients")
    harnesses.add_argument("--list", action="store_true", help="list every client (default)")

    queries = command("queries", cmd_queries, "print the SIEM queries mcpdr runs")
    queries.add_argument("--siem", choices=list(CONNECTORS), help="print one SIEM only")
    queries.add_argument("--days", type=_positive_int, help="lookback window in days")
    return parser


def _use_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    _use_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    if args.command in BANNER_COMMANDS and not getattr(args, "no_banner", False):
        banner.show()
    try:
        code = args.handler(args)
        sys.stdout.flush()
        return code
    except UsageError as error:
        log(f"mcpdr: {error}")
        return 2
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except KeyboardInterrupt:
        log("mcpdr: interrupted")
        return 130
    except EXPECTED_ERRORS as error:
        log(f"mcpdr: {redact_text(str(error))}")
        return 1


