"""Command-line wizard for setting up a VPS from the workstation."""

import argparse
import subprocess
import sys
from pathlib import Path

from setupvps import installer, profiles
from setupvps.installer import install, receipt as receipt, rollback_local
from setupvps.log import RunLog
from setupvps.server.provision import normalize_panel_path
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
        "Имя нового пользователя ОС и администратора 3x-ui",
        "Username for the new OS account and 3x-ui administrator",
    ))
    p.add_argument("--speedtest", action=argparse.BooleanOptionalAction,
                   help=tr(
                       "Установить Ookla Speedtest на VPS (по умолчанию выключено)",
                       "Install Ookla Speedtest on the VPS (disabled by default)",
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
            vpn_port = input(tr(
                "TCP-порт VPN [Enter — случайный для нового VPS]: ",
                "VPN TCP port [Enter for a random port on a new VPS]: ",
            )).strip()
            if vpn_port:
                argv.extend(["--vpn-port", vpn_port])
            while True:
                path = input(tr(
                    "Путь панели 3x-ui [Enter — случайный для нового VPS]: ",
                    "3x-ui panel path [Enter for a random path on a new VPS]: ",
                ))
                if not path:
                    break
                try:
                    base_path = normalize_panel_path(path)
                except ValueError as exc:
                    print(exc, file=sys.stderr)
                    continue
                argv.extend(["--panel-path", base_path])
                break
        args = p.parse_args(argv)
        args.interactive = wizard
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
        if not args.host and not (args.credentials or args.rollback_local or args.update_tools):
            p.error(tr("Укажите IP нового VPS", "Specify the IP address of the new VPS"))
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
                launcher = "& '" + str(Path(__file__).resolve().with_name("setup.cmd")).replace("'", "''") + "'"
                reset = f"{launcher} --rollback-local --alias {args.alias}"
                try:
                    if args.rollback_local:
                        rollback_local(args.alias, args.host, log, args.archive_legacy_key)
                    elif args.update_tools:
                        installer.update_tools(args.alias, args.host, log)
                    else:
                        install(args, log)
                except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 -- top-level diagnostic boundary
                    log.failed(exc)
                    if args.update_tools:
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


if __name__ == "__main__":
    sys.exit(main())
