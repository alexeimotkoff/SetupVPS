"""Language selection shared by the Windows wizard and the installed command-line tools."""

import argparse
import os
import re
import sys


def _windows_ui_language_id():
    import ctypes

    language_id = ctypes.windll.kernel32.GetUserDefaultUILanguage
    language_id.argtypes = []
    language_id.restype = ctypes.c_ushort
    return language_id()


def system_language():
    """Use the user's display language, independently of regional number/date formats."""
    if sys.platform == "win32":
        # A Windows LANGID uses the low ten bits for the primary language (LANG_RUSSIAN = 0x19).
        return "ru" if _windows_ui_language_id() & 0x3ff == 0x19 else "en"
    for key in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(key)
        if value:
            primary = value.split(":", 1)[0].split(".", 1)[0].split("@", 1)[0]
            return "ru" if primary.replace("-", "_").split("_", 1)[0].lower() == "ru" else "en"
    return "en"


def set_language(code):
    if code not in ("en", "ru"):
        raise ValueError("Unsupported language. Use 'en' or 'ru'.")
    os.environ["SETUPVPS_LANGUAGE"] = code


def get_language():
    # Entry points select the system preference. Older requests without a language use Russian.
    return "en" if os.environ.get("SETUPVPS_LANGUAGE") == "en" else "ru"


def tr(russian, english):
    return english if get_language() == "en" else russian


class _HelpFormatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        if prefix is None:
            prefix = tr("Использование: ", "usage: ")
        super().add_usage(usage, actions, groups, prefix)


class ArgumentParser(argparse.ArgumentParser):
    """Use the application's language for the standard CLI help headings and help switch."""

    def __init__(self, *args, **kwargs):
        show_help = kwargs.pop("add_help", True)
        kwargs.setdefault("formatter_class", _HelpFormatter)
        super().__init__(*args, add_help=False, **kwargs)
        self._positionals.title = tr("Позиционные аргументы", "positional arguments")
        self._optionals.title = tr("Параметры", "options")
        if show_help:
            self.add_argument("-h", "--help", action="help",
                              help=tr("показать эту справку и выйти", "show this help message and exit"))

    def error(self, message):
        if get_language() == "en":
            return super().error(message)
        # Match complete argparse diagnostics so option names and user-supplied values stay literal.
        argument, detail = "", message
        if message.startswith("argument ") and ": " in message:
            name, _, detail = message[len("argument "):].partition(": ")
            argument = f"аргумент {name}: "
        for pattern, translated in (
            (r"expected one argument", "требуется значение"),
            (r"invalid int value: (.*)", "некорректное целое число: {}"),
            (r"invalid choice: (.*) \(choose from (.*)\)", "недопустимое значение {} (допустимые значения: {})"),
            (r"unrecognized arguments: (.*)", "неизвестные аргументы: {}"),
            (r"not allowed with argument (.*)", "нельзя использовать вместе с аргументом {}"),
            (r"the following arguments are required: (.*)", "обязательные аргументы: {}"),
            (r"ambiguous option: (.*) could match (.*)", "неоднозначный параметр {} (возможные варианты: {})"),
            (r"ignored explicit argument (.*)", "лишнее значение: {}"),
        ):
            match = re.fullmatch(pattern, detail, re.DOTALL)
            if match:
                detail = translated.format(*match.groups())
                break
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: ошибка: {argument}{detail}\n")
