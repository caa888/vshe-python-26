from __future__ import annotations

import argparse
import contextlib
import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tmh import __version__
from tmh.adapters.cache import FileCache
from tmh.adapters.geoip import GeoIPResolver
from tmh.adapters.http import RequestsHttpTransport, SecretRedactor
from tmh.adapters.providers.base import RequestBudget
from tmh.adapters.providers.fixtures import FixtureProvider
from tmh.adapters.providers.hybrid import HybridAnalysisProvider
from tmh.adapters.providers.opentip import OpenTipProvider
from tmh.adapters.providers.otx import OtxProvider
from tmh.adapters.providers.threatfox import ThreatFoxProvider
from tmh.adapters.providers.urlscan import UrlscanProvider
from tmh.adapters.providers.virustotal import VirusTotalProvider
from tmh.adapters.providers.vulners import VulnersProvider
from tmh.adapters.sources.manual import parse_manual_iocs, read_ioc_file
from tmh.adapters.telegram import TelegramNotifier
from tmh.application.pipeline import CaseResult, run_pipeline
from tmh.application.ports import Provider
from tmh.domain.models import IOC, Mode
from tmh.domain.privacy import AllowlistLoader, OutboundPolicy
from tmh.domain.risk import CONTEXT_PROVIDERS, PROVIDER_CATALOG, SCORING_PROVIDERS
from tmh.hunting.profile import InfrastructureProfile
from tmh.hunting.questionnaire import run_questionnaire
from tmh.logging_config import attach_file_log, configure_logging
from tmh.paths import find_resource
from tmh.reporting.exporter import Reporter
from tmh.settings import ConfigError, Secrets, load_settings

DEFAULT_PROFILE_PATH = Path("workspace/profiles/infrastructure.json")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tmh",
        description="Threat Monitor & Hunter — пассивный анализ Suricata EVE/PCAP/Zeek, TI-обогащение и отчётность",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--demo", action="store_true", help="Безопасный DEMO на синтетических данных без сети"
    )
    mode_group.add_argument(
        "--live", action="store_true", help="Реальные запросы к разрешённым TI API по allowlist"
    )
    mode_group.add_argument(
        "--offline", action="store_true", help="Только локальный анализ без внешних запросов"
    )
    parser.add_argument(
        "--demo-malware",
        action="store_true",
        help="DEMO со сгенерированным Python-образцом и проверкой через Suricata",
    )

    parser.add_argument(
        "--setup", action="store_true", help="Интерактивное создание профиля инфраструктуры"
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Запустить опросник перед анализом (если stdin — TTY)",
    )
    parser.add_argument(
        "--logs",
        action="append",
        default=[],
        help="Путь к Suricata EVE JSON/NDJSON (можно несколько)",
    )
    parser.add_argument(
        "--pcap", action="append", default=[], help="Путь к PCAP/PCAPNG (обработка через TShark)"
    )
    parser.add_argument("--zeek-dir", help="Каталог с JSON-логами Zeek (conn/dns/http/ssl/files)")
    parser.add_argument("--inventory", help="JSON/CSV инвентаризация узлов")
    parser.add_argument(
        "--ioc",
        action="append",
        default=[],
        help="Ручной IOC (явно разрешает LIVE lookup только этого канонического IOC)",
    )
    parser.add_argument("--ioc-file", help="Файл со списком IOC (один на строку)")
    parser.add_argument(
        "--allowlist",
        action="append",
        default=[],
        help="Файл утверждённых IOC/CIDR/доменов для LIVE lookup (сужает набор разрешённых IOC)",
    )
    parser.add_argument(
        "--allow-manual-file",
        action="store_true",
        help="Разрешить LIVE lookup IOC из --ioc-file (без --allowlist)",
    )
    parser.add_argument(
        "--allow-manual-iocs",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--allow-full-urls",
        action="store_true",
        help="Разрешить передачу полного URL (иначе только хост)",
    )
    hash_group = parser.add_mutually_exclusive_group()
    hash_group.add_argument(
        "--allow-file-hashes",
        action="store_true",
        help="Разрешить передачу хешей файлов в TI API",
    )
    hash_group.add_argument(
        "--deny-file-hashes",
        action="store_true",
        help="Запретить передачу хешей файлов (переопределяет config.json)",
    )

    parser.add_argument(
        "--workdir",
        help="Рабочий каталог (по умолчанию текущий каталог, например /opt/work)",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Запустить локальный веб-интерфейс (по умолчанию http://127.0.0.1:8080)",
    )
    parser.add_argument("--web-host", default="127.0.0.1", help="Адрес привязки веб-сервера")
    parser.add_argument(
        "--web-port", type=int, default=8080, help="Порт веб-сервера (0 — случайный)"
    )
    parser.add_argument(
        "--web-token", help="Токен доступа к веб-интерфейсу (по умолчанию генерируется)"
    )
    parser.add_argument(
        "--console",
        action="store_true",
        help="Запустить интерактивный консольный клиент",
    )
    parser.add_argument(
        "--console-sampler",
        type=int,
        default=0,
        metavar="STEPS",
        help="Сделать N случайных выборов пунктов консоли и вывести псевдографику",
    )
    parser.add_argument(
        "--console-sampler-seed",
        type=int,
        default=None,
        help="Seed для повторяемого sampler",
    )
    parser.add_argument(
        "--console-sampler-delay",
        type=float,
        default=0.0,
        help="Пауза между выборов sampler, секунд",
    )
    parser.add_argument(
        "--console-sampler-demo",
        action="store_true",
        help="Включить быстрый DEMO в выборы sampler",
    )
    parser.add_argument(
        "--client",
        choices=["status", "reports", "demo", "interactive"],
        help="Консольная команда клиента (локально или через --server)",
    )
    parser.add_argument(
        "--server",
        default=None,
        help="URL запущенного веб-сервера TMH для --console/--client (например http://127.0.0.1:8080)",
    )
    parser.add_argument(
        "--token",
        default="",
        help="Токен доступа к веб-серверу (или переменная TMH_WEB_TOKEN)",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Путь к config.json (если не задан, используется config.json рабочего каталога или значения по умолчанию)",
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Путь к .env с ключами (по умолчанию .env рабочего каталога)",
    )
    parser.add_argument(
        "--output", help="Каталог для отчётов (по умолчанию workspace/reports/<case_id>/<run_id>)"
    )
    profile_group = parser.add_mutually_exclusive_group()
    profile_group.add_argument("--profile", help="Путь к infrastructure.json")
    profile_group.add_argument(
        "--no-profile", action="store_true", help="Не использовать профиль инфраструктуры"
    )

    parser.add_argument("--window-minutes", type=int, help="Аналитическое окно в минутах")
    parser.add_argument("--dns-threshold", type=int, help="Порог DNS-запросов в окне")
    parser.add_argument("--medium-risk", type=int, help="Нижняя граница medium (>=1)")
    parser.add_argument("--high-risk", type=int, help="Нижняя граница high")
    parser.add_argument("--critical-risk", type=int, help="Нижняя граница critical (<=100)")
    parser.add_argument(
        "--risk-model", choices=["baseline_v1", "multi_v1"], help="Версия модели риска"
    )
    parser.add_argument("--max-indicators", type=int, help="Максимум IOC для обогащения")
    parser.add_argument(
        "--providers",
        help="Список провайдеров через запятую (по умолчанию все включённые в config)",
    )
    parser.add_argument(
        "--format",
        choices=["json", "csv", "both"],
        help="Формат основного отчёта (по умолчанию both)",
    )
    parser.add_argument(
        "--deep", action="store_true", help="Получать связанные IOC (глубина 1, в пределах бюджета)"
    )
    parser.add_argument(
        "--related-pass",
        action="store_true",
        help="После совпадений дополнительно запросить связанные IOC (только LIVE, по политике и бюджету)",
    )
    parser.add_argument("--topology", action="store_true", help="Построить топологию сети")
    parser.add_argument("--timeline", action="store_true", help="Построить хронологию")
    parser.add_argument("--timelapse", action="store_true", help="Сформировать GIF-хронологию")
    parser.add_argument("--geo", action="store_true", help="Построить географическую карту")
    parser.add_argument(
        "--full", action="store_true", help="Включить все реализованные визуализации и провайдеры"
    )
    parser.add_argument(
        "--notify",
        action="store_true",
        help="Разрешить уведомления Telegram (только LIVE при настройке)",
    )
    parser.add_argument(
        "--notify-all",
        action="store_true",
        help="Отправлять уведомления Telegram для всех уровней риска (включая low/medium)",
    )
    parser.add_argument("--geoip-city", help="Путь к локальной GeoLite2-City.mmdb")
    parser.add_argument("--geoip-country", help="Путь к локальной GeoLite2-Country.mmdb")
    parser.add_argument("--geoip-asn", help="Путь к локальной GeoLite2-ASN.mmdb")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Уровень журналирования",
    )
    parser.add_argument("--version", action="version", version=f"tmh {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.workdir:
        workdir = Path(args.workdir).expanduser().resolve()
        if not workdir.is_dir():
            parser.error(f"Рабочий каталог не существует или не является каталогом: {workdir}")
        if args.web:
            os.chdir(workdir)

    if args.web:
        from tmh.web.server import serve_web

        return serve_web(
            host=args.web_host,
            port=args.web_port,
            token=args.web_token,
            log_level=args.log_level,
        )

    if args.setup:
        return _run_setup()

    if args.console or args.client or args.console_sampler > 0:
        import http.client

        from tmh.console_client import ConsoleClient

        client = ConsoleClient.create(
            workdir=Path(args.workdir).expanduser().resolve() if args.workdir else None,
            server_url=args.server,
            token=args.token,
        )
        if args.console_sampler > 0 and not args.client:
            return client.run_sampler(
                args.console_sampler,
                seed=args.console_sampler_seed,
                delay=args.console_sampler_delay,
                include_demo=args.console_sampler_demo,
            )
        action = args.client or "interactive"
        try:
            if action == "interactive":
                return client.interactive()
            if action == "status":
                st = client.status()
                print(json.dumps(st, ensure_ascii=False, indent=2))
                return 0
            if action == "reports":
                reports = client.list_reports()
                if not reports:
                    print("Отчётов пока нет")
                for rep in reports:
                    print(
                        f"{rep['case_id']} | {rep['mode']} | {rep['status']} | "
                        f"IOC={rep['iocs']} | {rep['risk_model']}"
                    )
                return 0
            if action == "demo":
                if args.server:
                    return client.run_remote_and_wait(
                        {
                            "mode": "demo",
                            "full": bool(args.full),
                            "risk_model": args.risk_model or "baseline_v1",
                        }
                    )
                return client.run_local_demo(
                    full=bool(args.full), risk_model=args.risk_model or "baseline_v1"
                )
        except (OSError, RuntimeError, ValueError, http.client.HTTPException) as exc:
            print(f"Ошибка консольного клиента: {exc}")
            return 2
        return 2

    selected_mode = (
        Mode.DEMO
        if args.demo
        else (Mode.LIVE if args.live else (Mode.OFFLINE if args.offline else None))
    )
    if selected_mode is None:
        parser.print_help()
        return 0
    return run_analysis(args)


def run_analysis(
    args: argparse.Namespace,
    *,
    on_complete: Callable[[CaseResult, Path, dict[str, Any]], None] | None = None,
) -> int:
    workdir_arg = getattr(args, "workdir", None)
    if workdir_arg:
        target = Path(workdir_arg).expanduser().resolve()
        with contextlib.chdir(target):
            return _run_analysis_in_workdir(args, on_complete=on_complete)
    return _run_analysis_in_workdir(args, on_complete=on_complete)


def _run_analysis_in_workdir(
    args: argparse.Namespace,
    *,
    on_complete: Callable[[CaseResult, Path, dict[str, Any]], None] | None = None,
) -> int:
    selected_mode = (
        Mode.DEMO
        if args.demo
        else (Mode.LIVE if args.live else (Mode.OFFLINE if args.offline else None))
    )
    if selected_mode is None:
        return 2

    redactor = SecretRedactor()
    logger = configure_logging(args.log_level, redactor)
    allow_manual_file = args.allow_manual_file or args.allow_manual_iocs
    default_config = Path("config.json")
    config_path = (
        Path(args.config) if args.config else (default_config if default_config.is_file() else None)
    )
    try:
        cli_overrides = _build_cli_overrides(args)
        settings = load_settings(config_path, cli_overrides=cli_overrides)
    except ConfigError as exc:
        logger.error("config_error %s", exc)
        return 2
    if settings.section("privacy").get("allow_file_hashes"):
        logger.info("privacy_allow_file_hashes enabled")

    default_env = Path(".env")
    env_path = (
        Path(args.env_file) if args.env_file else (default_env if default_env.is_file() else None)
    )
    secrets = Secrets.from_env(env_path)
    for key in ("TELEGRAM_BOT_TOKEN", "THREATFOX_AUTH_KEY", "VULNERS_API_KEY"):
        if secrets.has(key):
            redactor.add_secret(secrets.get(key))

    cli_parsed = parse_manual_iocs(list(args.ioc))
    if cli_parsed.errors:
        for err in cli_parsed.errors:
            logger.error("invalid_cli_ioc %s", err)
        return 2

    file_parsed = None
    if args.ioc_file:
        try:
            file_lines = read_ioc_file(Path(args.ioc_file))
        except OSError as exc:
            logger.error("ioc_file_error %s", exc)
            return 2
        file_parsed = parse_manual_iocs(file_lines)
        for err in file_parsed.errors:
            logger.warning("invalid_file_ioc %s", err)

    manual_values = [i.value for i in cli_parsed.iocs] + [
        i.value for i in (file_parsed.iocs if file_parsed else [])
    ]

    allow_entries: list[str] = []
    loader = AllowlistLoader()
    allow_paths = list(args.allowlist)
    demo_allowlist = find_resource("examples/approved_iocs.txt")
    if selected_mode == Mode.DEMO and not allow_paths and demo_allowlist.is_file():
        allow_paths.append(str(demo_allowlist))
    try:
        for path in allow_paths:
            allow_entries.extend(loader.load_file(path))
    except (OSError, ValueError) as exc:
        logger.error("allowlist_error %s", exc)
        return 2

    if selected_mode == Mode.LIVE:
        has_auth_source = bool(
            allow_entries or cli_parsed.iocs or (file_parsed and allow_manual_file)
        )
        if not has_auth_source:
            logger.error(
                "live_without_authorization --live требует непустой --allowlist, --ioc "
                "или --ioc-file вместе с --allow-manual-file (сеть не открывается)"
            )
            return 2
        if args.allowlist and not allow_entries:
            logger.error("allowlist_empty В --allowlist нет ни одной корректной записи")
            return 2
        if not (args.logs or args.pcap or args.zeek_dir or manual_values):
            logger.error(
                "no_input В LIVE-режиме требуется --logs, --pcap, --zeek-dir или --ioc/--ioc-file"
            )
            return 3

    profile = _resolve_profile(args, selected_mode)
    if args.interactive:
        interactive_profile, msg = run_questionnaire()
        logger.info("interactive_setup %s", msg)
        if interactive_profile is not None:
            profile = interactive_profile

    policy = OutboundPolicy.from_entries(
        allow_entries,
        policy=settings.section("privacy")["outbound_policy"],
        allow_full_urls=settings.section("privacy")["allow_full_urls"],
        allow_file_hashes=settings.section("privacy")["allow_file_hashes"],
        allow_manual_file=allow_manual_file,
        manual_iocs=cli_parsed.iocs,
        manual_file_iocs=file_parsed.iocs if file_parsed else None,
        internal_cidrs=profile.internal_cidrs if profile else None,
        internal_domains=profile.internal_domains if profile else None,
    )

    eve_paths = [Path(p) for p in args.logs]
    inventory_path = Path(args.inventory) if args.inventory else None
    malware_bundle = None
    if selected_mode == Mode.DEMO:
        demo_eve = find_resource("examples/eve.json")
        demo_inventory = find_resource("examples/inventory.json")
        if not eve_paths and demo_eve.is_file():
            eve_paths = [demo_eve]
        if inventory_path is None and demo_inventory.is_file():
            inventory_path = demo_inventory
        if args.demo_malware:
            from tmh.demo_malware import DemoMalwareError, prepare_demo_malware

            try:
                malware_bundle = prepare_demo_malware(Path("workspace/demo-malware"))
            except DemoMalwareError as exc:
                logger.error("demo_malware_failed %s", exc)
                return 2
            eve_paths.append(malware_bundle.eve)

    try:
        providers = _build_providers(args, settings, secrets, selected_mode, redactor)
    except ConfigError as exc:
        logger.error("provider_config_error %s", exc)
        return 2

    transport = RequestsHttpTransport(redactor=redactor) if selected_mode == Mode.LIVE else None
    notifier = TelegramNotifier(
        bot_token=secrets.get("TELEGRAM_BOT_TOKEN"),
        chat_id=secrets.get("TELEGRAM_CHAT_ID"),
        transport=transport,
    )
    geo_resolver = GeoIPResolver(
        city_db=Path(args.geoip_city) if args.geoip_city else None,
        country_db=Path(args.geoip_country) if args.geoip_country else None,
        asn_db=Path(args.geoip_asn) if args.geoip_asn else None,
        mode=selected_mode,
    )

    try:
        case = run_pipeline(
            settings=settings,
            mode=selected_mode,
            eve_paths=eve_paths,
            pcap_paths=[Path(p) for p in args.pcap],
            zeek_dir=Path(args.zeek_dir) if args.zeek_dir else None,
            inventory_path=inventory_path,
            manual_iocs=[*cli_parsed.iocs, *(file_parsed.iocs if file_parsed else [])],
            policy=policy,
            profile=profile,
            providers=providers,
            notifier=notifier,
            geo_resolver=geo_resolver,
            deep=args.deep or args.full,
            related_pass=args.related_pass
            or bool(settings.section("enrichment").get("related_pass", False)),
            notify=args.notify or args.notify_all,
            notify_all=args.notify_all,
            now=datetime(2026, 12, 12, 12, 0, tzinfo=UTC) if selected_mode == Mode.DEMO else None,
            logger=logger,
        )
    except Exception as exc:  # noqa: BLE001 - верхнеуровневая граница CLI, код выхода 1 по FR-04
        logger.error("pipeline_unexpected_error %s: %s", type(exc).__name__, exc)
        return 1
    finally:
        geo_resolver.close()

    if case.counters["events_total"] == 0 and not case.findings:
        logger.error(
            "no_usable_input Нет пригодных входных событий или ручных IOC: %s", case.reasons
        )
    if malware_bundle is not None:
        case.report_dict["malware_demo"] = malware_bundle.metadata

    reporter = Reporter()
    full_visuals = args.full
    try:
        out_dir = (
            Path(args.output)
            if args.output
            else Path("workspace/reports") / case.case_id / case.run_id
        )
        manifest = reporter.write(
            case,
            out_dir,
            output_format=settings.section("output")["format"],
            include_full_visuals=full_visuals,
            include_topology=full_visuals or args.topology or bool(args.pcap),
            include_timeline=full_visuals or args.timeline or bool(args.pcap),
            include_geo=full_visuals or args.geo,
            include_timelapse=full_visuals or args.timelapse,
            max_gif_frames=settings.section("limits")["gif_frames"],
        )
        attach_file_log(logger, out_dir / "monitoring.log", redactor)
        logger.info(
            "report_written dir=%s status=%s iocs=%d score_model=%s",
            out_dir,
            manifest["status"],
            len(case.findings),
            case.report_dict["risk_model"],
        )
        if args.notify or args.notify_all:
            notify_actions = [
                a for f in case.findings for a in f.actions if a.type.value == "notify"
            ]
            sent = sum(1 for a in notify_actions if a.notification_status == "sent")
            simulated = sum(1 for a in notify_actions if a.simulated)
            failed = [a for a in notify_actions if a.status.value == "failed"]
            skipped = [a for a in notify_actions if a.notification_status.startswith("skipped")]
            logger.info(
                "telegram_summary sent=%d simulated=%d skipped=%d failed=%d",
                sent,
                simulated,
                len(skipped),
                len(failed),
            )
            for action in [*failed, *skipped]:
                logger.warning(
                    "telegram_not_sent status=%s reason=%s",
                    action.notification_status,
                    action.reason,
                )
    except OSError as exc:
        logger.error("report_write_failed %s", exc)
        return 3

    _print_summary(case, out_dir, manifest)
    if on_complete is not None:
        on_complete(case, out_dir.resolve(), manifest)
    if manifest["status"] == "failed":
        return 3
    if case.counters["events_total"] == 0 and not case.findings:
        return 3
    return 0


def _build_cli_overrides(args: argparse.Namespace) -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    if args.window_minutes is not None:
        overrides.setdefault("analysis", {})["window_minutes"] = args.window_minutes
    if args.dns_threshold is not None:
        overrides.setdefault("analysis", {})["dns_query_threshold"] = args.dns_threshold
    if args.max_indicators is not None:
        overrides.setdefault("analysis", {})["max_indicators"] = args.max_indicators
    for arg_name, key in (
        ("medium_risk", "medium"),
        ("high_risk", "high"),
        ("critical_risk", "critical"),
        ("risk_model", "model"),
    ):
        val = getattr(args, arg_name)
        if val is not None:
            overrides.setdefault("risk", {})[key] = val
    if args.format:
        overrides.setdefault("output", {})["format"] = args.format
    if args.log_level:
        overrides.setdefault("output", {})["log_level"] = args.log_level
    if args.notify or args.notify_all:
        overrides.setdefault("response", {})["telegram_enabled"] = True
    if args.notify_all:
        overrides.setdefault("response", {})["notify_all"] = True
    if args.allow_full_urls:
        overrides.setdefault("privacy", {})["allow_full_urls"] = True
    if args.deny_file_hashes:
        overrides.setdefault("privacy", {})["allow_file_hashes"] = False
    elif args.allow_file_hashes:
        overrides.setdefault("privacy", {})["allow_file_hashes"] = True
    return overrides


def _resolve_profile(args: argparse.Namespace, mode: Mode) -> InfrastructureProfile | None:
    if args.no_profile:
        return None
    if args.profile:
        return InfrastructureProfile.load(Path(args.profile))
    if DEFAULT_PROFILE_PATH.is_file():
        return InfrastructureProfile.load(DEFAULT_PROFILE_PATH)
    demo_profile = find_resource("examples/profile.json")
    if mode == Mode.DEMO and demo_profile.is_file():
        return InfrastructureProfile.load(demo_profile)
    return None


def _build_providers(
    args: argparse.Namespace,
    settings: Any,
    secrets: Secrets,
    mode: Mode,
    redactor: SecretRedactor,
) -> list[Provider]:
    cfg_providers = settings.section("providers")
    selected = (
        [p.strip() for p in args.providers.split(",") if p.strip()]
        if args.providers
        else [k for k, v in cfg_providers.items() if v]
    )
    unknown = set(selected) - set(SCORING_PROVIDERS) - set(CONTEXT_PROVIDERS)
    if unknown:
        raise ConfigError(f"Неизвестные провайдеры: {', '.join(sorted(unknown))}")

    provider_classes: dict[str, type[Any]] = {
        "virustotal": VirusTotalProvider,
        "urlscan": UrlscanProvider,
        "opentip": OpenTipProvider,
        "hybrid_analysis": HybridAnalysisProvider,
        "otx": OtxProvider,
        "threatfox": ThreatFoxProvider,
        "vulners": VulnersProvider,
    }
    classes: dict[str, tuple[type[Any], str]] = {
        item["name"]: (provider_classes[item["name"]], item["env_key"]) for item in PROVIDER_CATALOG
    }
    if mode == Mode.DEMO:
        from tmh.domain.models import IOCType

        use_all = args.full or args.providers is not None
        return [
            FixtureProvider(
                name,
                scoring=name in SCORING_PROVIDERS,
                enabled=use_all or name in {"virustotal", "vulners"},
                supported_types=(
                    frozenset({IOCType.IP, IOCType.DOMAIN, IOCType.URL})
                    if name == "urlscan"
                    else frozenset({IOCType.CVE})
                    if name == "vulners"
                    else frozenset(IOCType) - {IOCType.CVE}
                ),
            )
            for name in selected
        ]

    transport = RequestsHttpTransport(redactor=redactor)
    cache = FileCache(
        Path("workspace/cache"),
        ttl_hours=settings.section("enrichment")["cache_ttl_hours"],
        mode=mode,
    )
    http_cfg = settings.section("http")
    budget = RequestBudget(
        max_requests=http_cfg["max_requests_per_run"],
        max_retry_wait_seconds=float(http_cfg.get("max_retry_wait_seconds", 30)),
    )
    providers: list[Provider] = []
    for name in selected:
        cls, env_key = classes[name]
        api_key = secrets.get(env_key)
        if api_key:
            redactor.add_secret(api_key)
        providers.append(
            cls(
                api_key=api_key,
                enabled=True,
                transport=transport,
                cache=cache,
                budget=budget,
                max_retries=http_cfg["max_retries"],
                max_retry_wait_seconds=float(http_cfg.get("max_retry_wait_seconds", 30)),
            )
        )
    return providers


def _run_setup() -> int:
    profile, msg = run_questionnaire()
    if profile is None:
        print(msg)
        return 0
    consent = input(f"\nСохранить профиль в {DEFAULT_PROFILE_PATH}? [y/N]: ").strip().lower()
    if consent in {"y", "yes", "д", "да"}:
        profile.save(DEFAULT_PROFILE_PATH)
        print(f"Профиль сохранён: {DEFAULT_PROFILE_PATH}")
    else:
        print("Сохранение отменено пользователем.")
    return 0


def _print_summary(case: Any, out_dir: Path, manifest: dict[str, Any]) -> None:
    print(f"\n=== TMH: кейс {case.case_id} ({case.mode.value}) ===")
    print(f"Статус: {manifest['status']} | Модель риска: {case.report_dict['risk_model']}")
    print(
        f"Событий: {case.counters['events_total']} | IOC: {case.counters['iocs_total']} | Узлов: {case.counters['hosts_total']}"
    )
    for finding in case.findings:
        risk = finding.risk
        if risk is None:
            continue
        warning = ""
        if risk.assessment_state.value == "insufficient":
            warning = " [ВНИМАНИЕ: НЕ ОЦЕНЕНО ДОСТОВЕРНО — 0/low НЕ означает безопасность]"
        elif risk.assessment_state.value == "preliminary":
            warning = " [ПРЕДВАРИТЕЛЬНАЯ ОЦЕНКА — требуется проверка аналитиком]"
        print(
            f"  - {finding.ioc.id}: score={risk.score} ({risk.level.value}), "
            f"state={risk.assessment_state.value}, alerts={finding.alert_count}, anomalies={finding.anomaly_count}, "
            f"scoring={risk.coverage.scoring_informative}/{risk.coverage.scoring_applicable}{warning}"
        )
    for reason in manifest["reasons"]:
        print(f"  ! {reason}")
    print(f"Отчёты сохранены в: {out_dir}")
    malware = case.report_dict.get("malware_demo")
    if malware:
        payload = malware.get("payload", {})
        suricata = malware.get("suricata", {})
        print(
            "Демо-образец: "
            f"{payload.get('filename', '?')} sha256={payload.get('sha256', '?')} | "
            f"Suricata: {suricata.get('mode', '?')}, алертов={suricata.get('alert_count', 0)}"
        )


__all__ = ["IOC", "build_parser", "main", "run_analysis"]

if __name__ == "__main__":
    raise SystemExit(main())
