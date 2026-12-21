"""Command-line wizard for setting up a VPS from the workstation."""

import argparse
import shlex
import subprocess
import sys
from pathlib import Path

from setupvps import installer, profiles
from setupvps.applications import APPLICATIONS, PANEL_APP, SPEEDTEST_APP, installed_apps, parse_app_ids, planned_apps
from setupvps.installer import install, receipt as receipt
from setupvps.log import RunLog
from setupvps.rollback import rollback_local
from setupvps.server.setup_i18n import ArgumentParser, set_language, system_language, tr


def ask_language(default):
    prompt = f"Выберите язык / Choose a language: 1. Русский (ru), 2. English (en) [{default}]: "
    while True:
        try:
            choice = input(prompt).strip().casefold()
        except EOFError:
            return default
        if not choice:
            return default
        if choice in ("1", "ru", "русский"):
            return "ru"
        if choice in ("2", "en", "english"):
            return "en"
        print("Введите 1 или 2 / Enter 1 or 2.", file=sys.stderr)


def main():
    default = system_language()
    set_language(default)
    language_parser = ArgumentParser(add_help=False, allow_abbrev=False)
    language_parser.add_argument("--lang", choices=("ru", "en"))
    language, argv = language_parser.parse_known_args()
    wizard = not argv
    terminal = all(stream is not None and stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr))
    if language.lang:
        set_language(language.lang)
    elif wizard or (terminal and "-h" not in argv and "--help" not in argv):
        try:
            set_language(ask_language(default))
        except KeyboardInterrupt:
            return 130
    p = ArgumentParser(
        description=tr(
            "Настройка нового VPS с Ubuntu или Debian с этого ПК.",
            "Set up a new Ubuntu or Debian VPS from your workstation.",
        )
    )
    p.add_argument("--lang", choices=("ru", "en"), help=tr("Язык мастера", "Wizard language"))
    p.add_argument(
        "host", nargs="?", help=tr(
            "IP нового VPS. Для команд с сохранённым алиасом IP можно пропустить.",
            "IP address of the new VPS. Optional for commands using a saved alias.",
        )
    )
    p.add_argument("--alias", help=tr("Имя SSH-алиаса на этом ПК", "SSH alias on this PC"))
    p.add_argument(
        "--description", help=tr(
            "Необязательное описание VPS на этом ПК, до {} символов",
            "Optional description on this PC, up to {} characters",
        ).format(profiles.MAX_DESCRIPTION_LENGTH)
    )
    p.add_argument("--username", help=tr(
        "Имя нового пользователя ОС",
        "Username for the new OS account",
    ))
    p.add_argument("--reboot", choices=("now", "defer"), help=tr(
        "После обновления ОС перезагрузить VPS или отложить перезагрузку. При первой настройке по умолчанию now.",
        "Reboot after the OS update or defer it. Initial setup defaults to now.",
    ))
    p.add_argument("--check-tcp", type=int, action="append", metavar="PORT", help=tr(
        "Разрешить проверки доступности указанного TCP-порта VPS с этого ПК.",
        "Allow connection checks from this PC to this specific VPS TCP port.",
    ))
    p.add_argument("--apps", action="append", metavar="IDS", help=tr(
        "Приложения через запятую: 3x-ui, speedtest, docker. Для 3x-ui Docker устанавливается автоматически. Без параметра — 3x-ui. none — только SSH.",
        "Comma-separated IDs: 3x-ui, speedtest, docker. 3x-ui includes Docker. Defaults to 3x-ui. Use none for SSH only.",
    ))
    p.add_argument("--speedtest", action="append_const", const=True, help=tr(
        "Также установить Ookla Speedtest CLI (по умолчанию выключено)",
        "Also install Ookla Speedtest CLI (off by default)",
    ))
    p.add_argument("--no-speedtest", action="append_const", dest="speedtest", const=False, help=tr(
        "Пропустить Speedtest без удаления программы", "Skip Speedtest without uninstalling it",
    ))
    p.add_argument("--apt-security-mirror", action=argparse.BooleanOptionalAction, help=tr(
        "Выбрать региональное зеркало Ubuntu сразу или отключить автоматическое переключение",
        "Select the Ubuntu country mirror immediately or disable automatic fallback",
    ))
    p.add_argument(
        "--vpn-port", type=int, help=tr(
            "TCP-порт первого VPN-подключения (по умолчанию случайный)",
            "TCP port for the first VPN connection (random by default)",
        )
    )
    p.add_argument(
        "--panel-path", metavar="PATH", help=tr(
            "Путь панели 3x-ui, по умолчанию 20 случайных букв",
            "3x-ui panel path (20 random letters by default)",
        )
    )
    p.add_argument(
        "--initial-port", default=22, type=int, help=tr(
            "Текущий порт SSH для входа на VPS (по умолчанию 22)",
            "Initial SSH port provided by your host (default 22)",
        )
    )
    p.add_argument(
        "--bootstrap-key", type=Path, help=tr(
            "Закрытый ключ для первого входа по SSH (необязательно)",
            "Optional private key for the first SSH login",
        )
    )
    p.add_argument(
        "--bootstrap-user",
        default="root",
        help=tr(
            "Исходный логин провайдера, например root, ubuntu, debian или admin. Для входа без root нужен sudo без пароля",
            "Initial provider login, e.g. root, ubuntu, debian or admin. Non-root accounts require passwordless sudo",
        ),
    )
    action = p.add_mutually_exclusive_group()
    action.add_argument(
        "--list-aliases", action="store_true", help=tr(
            "Показать алиасы из SSH-конфига этого ПК",
            "List aliases from this PC’s SSH configuration",
        )
    )
    action.add_argument(
        "--credentials", action="store_true", help=tr(
            "Показать сохранённый отчёт для --alias",
            "Show the saved login details for --alias",
        )
    )
    action.add_argument(
        "--credentials-by-alias", metavar="ALIAS", help=tr(
            "Показать локальный отчёт по SSH-алиасу",
            "Show locally saved login details for an SSH alias",
        )
    )
    action.add_argument(
        "--update-tools", action="store_true", help=tr(
            "Обновить серверные утилиты завершённой установки по --alias",
            "Update server tools for the completed installation identified by --alias",
        )
    )
    action.add_argument("--add-apps", action="append", nargs="?", const="", metavar="IDS", help=tr(
        "Добавить 3x-ui, speedtest и/или docker по --alias. Без списка открывается каталог.",
        "Add 3x-ui, speedtest and/or docker to --alias. Omit IDs to open the catalog.",
    ))
    action.add_argument(
        "--rollback-local",
        action="store_true",
        help=tr(
            "Архивировать локальные файлы SSH этой установки и освободить алиас без подключения к VPS",
            "Archive this installation's local SSH files and release its alias without connecting",
        ),
    )
    p.add_argument(
        "--archive-legacy-key",
        action="store_true",
        help=tr(
            "С --rollback-local также архивировать проверенную пару ключей прежней версии установщика",
            "With --rollback-local, also archive the verified key pair from the previous installer",
        ),
    )
    try:
        if wizard:
            host = input(tr("IP нового VPS: ", "IP address of the new VPS: ")).strip()
            alias = input(tr("Новый SSH-алиас на этом ПК: ", "New SSH alias on this PC: ")).strip()
            initial = input(tr(
                "Текущий SSH-порт провайдера [22]: ",
                "Current SSH port provided by your host [22]: ",
            )).strip() or "22"
            user = input(tr(
                "Логин SSH, выданный провайдером [root]: ",
                "SSH username provided by your host [root]: ",
            )).strip() or "root"
            argv = [host, "--alias", alias, "--initial-port", initial, "--bootstrap-user", user]
        args = p.parse_args(argv)
        args.interactive = wizard
        if args.speedtest is not None:
            if len(set(args.speedtest)) > 1:
                raise ValueError(tr("Указаны и --speedtest, и --no-speedtest.",
                                    "Cannot combine --speedtest and --no-speedtest."))
            args.speedtest = args.speedtest[0]
        if args.apps is not None:
            args.apps = list(parse_app_ids(",".join(args.apps)))
            if (not args.apps and args.speedtest) or (SPEEDTEST_APP in args.apps and args.speedtest is False):
                raise ValueError(tr("Выбор Speedtest противоречит --apps.",
                                    "Speedtest choice conflicts with --apps."))
            if args.speedtest and SPEEDTEST_APP not in args.apps:
                args.apps.append(SPEEDTEST_APP)
        if args.add_apps is not None:
            args.add_apps = parse_app_ids(",".join(args.add_apps)) if args.add_apps != [""] else ""
        if args.add_apps is not None and (
            args.apps is not None or args.username is not None or args.bootstrap_key is not None
            or args.speedtest is not None or args.description is not None
            or args.initial_port != 22 or args.bootstrap_user != "root"
        ):
            raise ValueError(tr(
                "--add-apps использует сохранённый SSH-профиль. Уберите параметры первичной настройки.",
                "--add-apps uses the saved SSH profile. Remove initial setup options.",
            ))
        if args.list_aliases:
            names = profiles.configured_aliases(Path.home() / ".ssh" / "config")
            for key in sorted(names):
                print(names[key])
            return 0
        if args.credentials_by_alias is not None:
            if (
                args.alias is not None
                and args.alias.casefold() != args.credentials_by_alias.casefold()
            ):
                p.error(tr(
                    "Указаны разные алиасы в --alias и --credentials-by-alias",
                    "--alias and --credentials-by-alias specify different aliases",
                ))
            args.alias = args.credentials_by_alias
            args.credentials = True
        if not args.alias:
            p.error(tr(
                "Укажите --alias или посмотрите имена командой --list-aliases",
                "Specify --alias or list saved names with --list-aliases",
            ))
        if not profiles.LOGIN.fullmatch(args.bootstrap_user):
            raise ValueError(tr(
                "Недопустимый логин провайдера",
                "Invalid SSH username for the provider account",
            ))
        if not profiles.SAFE_ALIAS.fullmatch(args.alias) or not 1 <= args.initial_port <= 65535:
            raise ValueError(tr("Недопустимый алиас или порт", "Invalid alias or port"))
        if not args.host and not (args.credentials or args.rollback_local or args.update_tools
                                  or args.add_apps is not None):
            p.error(tr("Укажите IP нового VPS", "Specify the IP address of the new VPS"))
        private = Path.home() / ".ssh" / "vps-setup"
        statepath = profiles.active_statepath(private, args.alias)
        if wizard and not statepath.is_file():
            args.apps = prompt_applications(tuple(APPLICATIONS))
            args.app_settings = prompt_app_settings(args.apps, initial_port=args.initial_port)
        elif wizard:
            saved = profiles.read_state(statepath)
            if "panel_path" not in saved and PANEL_APP in planned_apps(saved):
                args.app_settings = prompt_app_settings((PANEL_APP,), initial_port=args.initial_port,
                                                       fields={"panel_path"})
        if args.add_apps is not None:
            if not statepath.is_file():
                raise ValueError(tr(
                    "Для алиаса {} нет сохранённых данных установки.",
                    "No saved installation data for alias {}.",
                ).format(args.alias))
            state = profiles.read_state(statepath)
            if args.host and profiles.normalize_ip(args.host) != state["host"]:
                raise ValueError(tr(
                    "Указанный IP отличается от сохранённого для этого алиаса.",
                    "The IP address differs from the one saved for this alias.",
                ))
            if not state.get("verified"):
                raise ValueError(tr("Сначала завершите настройку VPS.", "Complete initial VPS setup first."))
            present = installed_apps(state)
            if args.add_apps == "":
                available = tuple(app_id for app_id in APPLICATIONS if app_id not in present or app_id == "docker")
                args.add_apps = prompt_applications(available, installed=present)
                if args.add_apps:
                    args.app_settings = prompt_app_settings(
                        args.add_apps,
                        initial_port=state["ports"]["ssh"],
                        saved_settings={app_id: installer.saved_app_settings(state, app_id) for app_id in args.add_apps},
                    )
            if not args.add_apps:
                if args.panel_path or args.vpn_port is not None:
                    installer.requested_app_settings(args, ())
                return 0
            args.app_settings = installer.requested_app_settings(args, args.add_apps, initial_port=state["ports"]["ssh"])
        elif not (args.credentials or args.rollback_local or args.update_tools):
            if args.apps is not None:
                installer.requested_app_settings(args, args.apps, initial_port=args.initial_port)
        if args.archive_legacy_key and not args.rollback_local:
            p.error(tr(
                "--archive-legacy-key используется вместе с --rollback-local",
                "--archive-legacy-key requires --rollback-local",
            ))
        if args.credentials:
            statepath = profiles.active_statepath(Path.home() / ".ssh" / "vps-setup", args.alias)
            if not statepath.is_file():
                raise ValueError(tr(
                    "Для алиаса {} нет сохранённых данных установки.",
                    "No saved installation data for alias {}.",
                ).format(args.alias))
            args.alias = statepath.stem
            state = profiles.read_state(statepath)
            if args.host is not None and profiles.normalize_ip(args.host) != state["host"]:
                raise ValueError(tr(
                    "Указанный IP отличается от сохранённого для этого алиаса.",
                    "The IP address differs from the one saved for this alias.",
                ))
            installer.print_installation_result(installer.saved_receipt(args.alias, state), state)
        else:
            sshdir = Path.home() / ".ssh"
            sshdir.mkdir(mode=0o700, parents=True, exist_ok=True)
            private = sshdir / "vps-setup"
            private.mkdir(mode=0o700, exist_ok=True)
            with RunLog(private, args.alias, installation=not (args.rollback_local or args.update_tools)) as log:
                if sys.platform == "win32":
                    launcher = "& '" + str(Path(__file__).resolve().with_name("setup.cmd")).replace("'", "''") + "'"
                else:
                    launcher = shlex.join([sys.executable, str(Path(__file__).resolve())])
                reset = f"{launcher} --rollback-local --alias {args.alias}"
                try:
                    if args.rollback_local:
                        rollback_local(args.alias, args.host, log, args.archive_legacy_key)
                    elif args.update_tools:
                        installer.update_tools(args.alias, args.host, log)
                    elif args.add_apps is not None:
                        state = installer.add_applications(
                            args.alias, args.add_apps, log, app_settings=args.app_settings,
                            apt_security_mirror=args.apt_security_mirror, check_tcp=args.check_tcp,
                            expected_installation=state["installation"],
                        )
                        installer.print_installation_result(installer.saved_receipt(statepath.stem, state), state)
                    else:
                        install(args, log)
                except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 -- top-level diagnostic boundary
                    log.failed(exc)
                    if args.update_tools or args.add_apps is not None:
                        if args.add_apps is not None:
                            log.note(tr(
                                "Чтобы продолжить установку приложений, повторите ту же команду --add-apps.",
                                "To resume adding apps, repeat the same --add-apps command.",
                            ))
                            return 130 if isinstance(exc, KeyboardInterrupt) else 1
                        log.note(tr(
                            "Чтобы повторить обновление утилит: {} --update-tools --alias {}",
                            "To retry the tool update: {} --update-tools --alias {}",
                        ).format(launcher, args.alias))
                        return 130 if isinstance(exc, KeyboardInterrupt) else 1
                    if not args.rollback_local:
                        log.note(
                            tr(
                                "Для продолжения на том же VPS повторите исходную команду с тем же IP и алиасом.",
                                "To resume on the same VPS, repeat the original command with the same IP address and alias.",
                            )
                        )
                    log.note(tr(
                        "Локальный откат для этого алиаса: {}",
                        "Local rollback for this alias: {}",
                    ).format(reset))
                    return 130 if isinstance(exc, KeyboardInterrupt) else 1
    except EOFError:
        print(tr("SetupVPS: Ввод завершён.", "SetupVPS: Input closed."), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(tr("SetupVPS: Остановлено пользователем (Ctrl+C).", "SetupVPS: Stopped by the user (Ctrl+C)."), file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("SetupVPS:", exc, file=sys.stderr)
        return 1
    return 0


def prompt_applications(available, *, installed=()):
    if installed:
        print(tr("Установленные приложения", "Installed applications"))
        for app_id in installed:
            print("  " + APPLICATIONS[app_id].name)
    if not available:
        print(tr("Все приложения уже установлены.", "All applications are already installed."))
        return []
    print(tr("Приложения", "Applications"))
    if "3x-ui" in available:
        print(tr("Для 3x-ui мастер проверит Docker и установит недостающие компоненты.",
                 "3x-ui requires Docker. Setup checks it and installs missing components."))
    for number, app_id in enumerate(available, 1):
        print(f"  {number}. {APPLICATIONS[app_id].name}")
    while True:
        answer = input(tr(
            "Номера через запятую [Enter — пропустить]: ",
            "Numbers separated by commas [Enter to skip]: ",
        )).strip()
        if not answer:
            return []
        try:
            numbers = [int(part) for part in answer.split(",")]
            if all(1 <= number <= len(available) for number in numbers):
                return [app_id for number, app_id in enumerate(available, 1) if number in numbers]
        except ValueError:
            pass
        print(tr("Укажите номера приложений из списка.", "Enter application numbers from the list."), file=sys.stderr)


def prompt_app_settings(app_ids, *, initial_port=None, saved_settings=None, fields=None):
    result = {}
    for app_id in app_ids:
        for field in APPLICATIONS[app_id].settings:
            if ((fields is not None and field.key not in fields)
                    or (saved_settings or {}).get(app_id, {}).get(field.key) is not None):
                continue
            while True:
                value = input(f"{field.label} [{field.hint}]: ").strip()
                try:
                    checked = installer.application_settings((app_id,), {app_id: {field.key: value}}, initial_port=initial_port)
                except ValueError as exc:
                    print(exc, file=sys.stderr)
                    continue
                result.setdefault(app_id, {}).update(checked[app_id])
                break
    return result


if __name__ == "__main__":
    sys.exit(main())
