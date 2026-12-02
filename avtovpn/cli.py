"""avtovpn — установка и управление VPN-панелью 3X-UI на удалённом сервере по SSH."""
from __future__ import annotations

import functools
import ipaddress
import re
import secrets
import ssl
import string
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime

import click

from . import __version__
from .ssh import CONFIG_DIR, Remote, RemoteError

LOG_DIR = CONFIG_DIR / "logs"


def _setup_stdio() -> None:
    """Корректный вывод кириллицы: UTF-8 при перенаправлении вывода, без падений на «чужих» кодировках."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if sys.platform == "win32" and not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
        except Exception:  # noqa: BLE001
            pass


_setup_stdio()

# ------------------------------------------------------------ генераторы ----
_ALNUM = string.ascii_letters + string.digits
_LOWER_DIGITS = string.ascii_lowercase + string.digits


def gen_password(length: int = 20) -> str:
    while True:
        pw = "".join(secrets.choice(_ALNUM) for _ in range(length))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


def gen_username() -> str:
    return "admin" + "".join(secrets.choice(_LOWER_DIGITS) for _ in range(5))


def gen_path() -> str:
    return "/" + "".join(secrets.choice(_LOWER_DIGITS) for _ in range(16)) + "/"


def gen_port(exclude: set[int]) -> int:
    while True:
        port = 20000 + secrets.randbelow(40001)
        if port not in exclude:
            return port


def auto_domain(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if addr.version != 4:
        raise click.UsageError("Для IPv6-адреса укажите доменное имя через --domain.")
    return ip.replace(".", "-") + ".sslip.io"


# ------------------------------------------------------------ валидаторы ----
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
_PATH_SEG_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_PORT_SPEC_RE = re.compile(r"^(\d{1,5})(?::(\d{1,5}))?(?:/(tcp|udp))?$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _v_host(ctx, param, value):
    if value is None:
        return value
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise click.BadParameter("нужен IP-адрес сервера, например 203.0.113.10")


def _v_domain(ctx, param, value):
    if not value:
        return None
    value = value.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(value):
        raise click.BadParameter(f"некорректное доменное имя: {value}")
    return value


def _v_path(ctx, param, value):
    if not value:
        return None
    segments = [s for s in value.strip().split("/") if s]
    if not segments or not all(_PATH_SEG_RE.match(s) for s in segments):
        raise click.BadParameter("путь может содержать только латинские буквы, цифры, '-', '_' и '/'")
    return "/" + "/".join(segments) + "/"


def _v_user(ctx, param, value):
    if not value:
        return None
    if not _USER_RE.match(value):
        raise click.BadParameter("логин: 3–32 символа, латинские буквы, цифры, '.', '_', '-'")
    return value


def _v_password(ctx, param, value):
    if not value:
        return None
    if len(value) < 8:
        raise click.BadParameter("пароль должен быть не короче 8 символов")
    if not all(33 <= ord(c) <= 126 for c in value):
        raise click.BadParameter("пароль: только печатные ASCII-символы без пробелов")
    return value


def _v_email(ctx, param, value):
    if not value:
        return None
    if not _EMAIL_RE.match(value):
        raise click.BadParameter("некорректный e-mail")
    return value


def _parse_port_spec(spec: str) -> str:
    m = _PORT_SPEC_RE.match(spec)
    if not m:
        raise click.BadParameter(f"некорректный порт: {spec} (примеры: 443, 8443/tcp, 10000:10100/udp)")
    lo, hi, proto = m.group(1), m.group(2), m.group(3)
    for p in (lo, hi):
        if p is not None and not 1 <= int(p) <= 65535:
            raise click.BadParameter(f"порт вне диапазона 1–65535: {p}")
    if hi is not None and not proto:
        raise click.BadParameter(f"для диапазона портов укажите протокол: {spec}/tcp или {spec}/udp")
    return spec


def _v_ports_csv(ctx, param, value):
    if value is None:
        return []
    items = [p.strip() for p in re.split(r"[,\s]+", value) if p.strip()]
    return [_parse_port_spec(p) for p in items]


def _v_ports_list(ctx, param, value):
    return [_parse_port_spec(p) for p in value]


def _port_base(spec: str) -> int:
    return int(_PORT_SPEC_RE.match(spec).group(1))


# --------------------------------------------------------------- вывод ------
def _prompt_secret(text: str) -> str | None:
    if not sys.stdin.isatty():
        return None
    return click.prompt(text, hide_input=True, default="", show_default=False) or None


def _print_table(title: str, rows: list[tuple[str, str]], color: str = "green") -> None:
    rows = [(k, v) for k, v in rows if v not in (None, "")]
    width = max(len(k) for k, _ in rows) if rows else 0
    click.echo()
    click.secho(f"=== {title} ===", fg=color, bold=True)
    for key, value in rows:
        click.echo(f"  {key.ljust(width)} : {value}")


class OutputPrinter:
    """Показывает вывод агента, собирает @@RESULT и пишет полный журнал."""

    def __init__(self, log_file):
        self.log = log_file
        self.results: dict[str, str] = {}
        self.in_debug = False

    def feed(self, line: str) -> None:
        self.log.write(line + "\n")
        self.log.flush()
        if line.startswith("@@RESULT "):
            key, _, value = line[len("@@RESULT "):].partition("=")
            self.results[key.strip()] = value
            return
        if line.startswith("@@ERROR"):
            return
        if line == "@@DEBUG-BEGIN":
            self.in_debug = True
            click.secho("\n================ Отладочная информация ================", fg="yellow", bold=True)
            return
        if line == "@@DEBUG-END":
            self.in_debug = False
            click.secho("=======================================================", fg="yellow", bold=True)
            return
        if self.in_debug:
            click.echo(line)
        elif line.startswith("==> "):
            click.secho(line, fg="cyan", bold=True)
        elif line.startswith("[WARN]"):
            click.secho(line, fg="yellow")
        elif line.startswith("[ERROR]"):
            click.secho(line, fg="red", bold=True)
        else:
            click.echo(line)


class Session:
    """Подключение к серверу + запуск действий агента."""

    def __init__(self, kw: dict):
        self.host = kw["host"]
        self.user = kw["user"]
        self.verbose = kw.get("verbose", False)
        self.ssh_port = kw["ssh_port"]
        self.remote = Remote(
            host=self.host,
            user=self.user,
            password=kw.get("ssh_password"),
            key_file=kw.get("key_file"),
            port=self.ssh_port,
            prompt=_prompt_secret,
        )

    def __enter__(self) -> "Session":
        click.secho(f"Подключение к {self.user}@{self.host}:{self.ssh_port} ...", dim=True)
        self.remote.connect()
        self.remote.ensure_root()
        click.secho("Подключено.", dim=True)
        return self

    def __exit__(self, *exc) -> None:
        self.remote.close()

    def run(self, action: str, params: dict | None = None) -> dict[str, str]:
        params = dict(params or {})
        params["VERBOSE"] = int(bool(self.verbose))
        params.setdefault("CONN_SSH_PORT", self.ssh_port)
        params.setdefault("SERVER_IP", self.host)

        LOG_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        log_path = LOG_DIR / f"{self.host.replace(':', '_')}_{action}_{stamp}.log"
        with open(log_path, "w", encoding="utf-8") as log_file:
            printer = OutputPrinter(log_file)
            code = self.remote.run_agent(action, params, printer.feed)

        if code != 0:
            click.echo()
            click.secho(f"ОШИБКА: команда «{action}» завершилась с кодом {code}.", fg="red", bold=True)
            click.echo(f"Полный журнал на этом компьютере: {log_path}")
            click.echo("Журнал на сервере: /var/log/avtovpn.log")
            raise SystemExit(1)
        return printer.results


def check_from_here(url: str, cert_type: str | None) -> None:
    """Проверить доступность панели с компьютера, где запущен avtovpn."""
    ctx = ssl.create_default_context()
    if cert_type == "selfsigned":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(url, timeout=15, context=ctx) as resp:
            code = resp.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception as e:  # noqa: BLE001
        click.secho(
            f"[WARN] С этого компьютера панель недоступна: {e}\n"
            "       На сервере проверка прошла — возможно, порт блокирует ваша сеть или провайдер.",
            fg="yellow",
        )
        return
    if code == 200:
        click.secho("Проверка с этого компьютера: панель доступна по HTTPS (HTTP 200).", fg="green")
    else:
        click.secho(f"[WARN] С этого компьютера панель ответила кодом HTTP {code}.", fg="yellow")


def _cert_label(results: dict) -> str:
    kind = {"letsencrypt": "Let's Encrypt", "selfsigned": "самоподписанный"}.get(
        results.get("CERT_TYPE", ""), results.get("CERT_TYPE", "")
    )
    expires = results.get("CERT_EXPIRES")
    return f"{kind}, действует до {expires}" if expires else kind


def _panel_rows(results: dict, password: str | None = None) -> list[tuple[str, str]]:
    rows = [
        ("Адрес панели", results.get("URL", "")),
        ("Логин", results.get("USER", "")),
    ]
    if password:
        rows.append(("Пароль", password))
    rows += [
        ("Домен", results.get("DOMAIN", "")),
        ("Порт панели", results.get("PORT", "")),
        ("Путь панели", results.get("PATH", "")),
        ("Версия 3X-UI", results.get("VERSION", "")),
        ("Сертификат", _cert_label(results)),
    ]
    if results.get("FIREWALL") == "on":
        rows += [
            ("Firewall", "ufw включён"),
            ("Порты для VPN", results.get("EXTRA_PORTS", "") or "не открыты (avtovpn ports open ...)"),
        ]
    elif results.get("FIREWALL") == "off":
        rows.append(("Firewall", "выключен, все порты открыты"))
    return rows


# ------------------------------------------------------------- опции --------
def handle_errors(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except RemoteError as e:
            click.secho(f"ОШИБКА: {e}", fg="red", bold=True, err=True)
            if e.hint:
                click.echo(f"Подсказка: {e.hint}", err=True)
            raise SystemExit(2)
        except KeyboardInterrupt:
            click.secho(
                "\nПрервано пользователем. На сервере команда могла остаться выполненной частично.",
                fg="yellow", err=True,
            )
            raise SystemExit(130)

    return wrapper


def _apply(options):
    def decorator(f):
        for option in reversed(options):
            f = option(f)
        return f

    return decorator


connection_options = _apply([
    click.option("-H", "--host", prompt="IP адрес сервера", callback=_v_host,
                 help="IP-адрес сервера (обязательно)."),
    click.option("-u", "--user", prompt="Логин администратора (SSH)",
                 help="Логин администратора для входа по SSH (обязательно). Не root — через sudo."),
    click.option("-p", "--password", "ssh_password", envvar="AVTOVPN_SSH_PASSWORD",
                 help="Пароль SSH (или переменная AVTOVPN_SSH_PASSWORD). Без него — вход по ключу, "
                      "при неудаче пароль будет запрошен."),
    click.option("-k", "--key", "key_file", type=click.Path(exists=True, dir_okay=False),
                 help="Путь к приватному SSH-ключу."),
    click.option("--ssh-port", type=click.IntRange(1, 65535), default=22, show_default=True,
                 help="Порт SSH."),
    click.option("-v", "--verbose", is_flag=True, help="Показывать полный вывод команд на сервере."),
])

install_options = _apply([
    click.option("-d", "--domain", callback=_v_domain,
                 help="Доменное имя панели (A-запись должна указывать на IP сервера). "
                      "По умолчанию <ip>.sslip.io."),
    click.option("--path", "panel_path", callback=_v_path,
                 help="Секретный путь в URL панели. По умолчанию случайный."),
    click.option("--panel-port", type=click.IntRange(1024, 65535),
                 help="Порт панели. По умолчанию случайный свободный 20000–60000."),
    click.option("--panel-user", callback=_v_user, help="Логин панели. По умолчанию случайный."),
    click.option("--panel-password", callback=_v_password, help="Пароль панели. По умолчанию случайный."),
    click.option("--email", callback=_v_email, help="E-mail для Let's Encrypt (необязательно)."),
    click.option("--firewall", is_flag=True,
                 help="Включить ufw: входящие разрешены только на SSH, 80, порт панели и --open-ports. "
                      "По умолчанию ufw выключен и все порты открыты."),
    click.option("--open-ports", default="443", show_default=True, callback=_v_ports_csv,
                 help="С --firewall: порты для VPN-подключений (inbound) через запятую; '' — не открывать."),
    click.option("--upgrade", is_flag=True, help="Дополнительно выполнить apt upgrade."),
    click.option("--no-swap", is_flag=True,
                 help="Не создавать swap (по умолчанию создаётся при ОЗУ < 2 ГБ и отсутствии swap)."),
    click.option("--skip-dns-check", is_flag=True, help="Не проверять, что домен указывает на IP сервера."),
    click.option("--self-signed-fallback", is_flag=True,
                 help="Если Let's Encrypt не выдал сертификат — использовать самоподписанный."),
])


# --------------------------------------------------------------- CLI --------
@click.group(context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 110})
@click.version_option(__version__, prog_name="avtovpn")
def main():
    """avtovpn — установка и управление VPN-панелью 3X-UI на сервере Ubuntu 24.04 по SSH.

    \b
    Примеры:
      avtovpn install -H 203.0.113.10 -u root
      avtovpn install -H 203.0.113.10 -u admin -p 'secret' -d vpn.example.com
      avtovpn status  -H 203.0.113.10 -u root
    """


def _install_params(kw: dict) -> tuple[dict, dict, list[str]]:
    auto: list[str] = []
    host = kw["host"]

    domain = kw["domain"]
    if not domain:
        domain = auto_domain(host)
        auto.append("domain")

    open_ports = kw["open_ports"]
    reserved = {kw["ssh_port"], 80} | {_port_base(p) for p in open_ports}
    port = kw["panel_port"]
    if port is None:
        port = gen_port(reserved)
        auto.append("port")
    elif port in reserved:
        raise click.BadParameter(f"порт {port} уже используется под SSH/HTTP/VPN", param_hint="--panel-port")

    path = kw["panel_path"]
    if not path:
        path = gen_path()
        auto.append("path")
    user = kw["panel_user"]
    if not user:
        user = gen_username()
        auto.append("user")
    password = kw["panel_password"]
    if not password:
        password = gen_password()
        auto.append("password")

    params = dict(
        SERVER_IP=host,
        DOMAIN=domain,
        PANEL_PORT=port,
        PANEL_PORT_AUTO=int("port" in auto),
        PANEL_PATH=path,
        PANEL_USER=user,
        PANEL_PASS=password,
        LE_EMAIL=kw["email"] or "",
        CONN_SSH_PORT=kw["ssh_port"],
        EXTRA_PORTS=" ".join(open_ports),
        UPGRADE=int(kw["upgrade"]),
        SWAP_MODE="off" if kw["no_swap"] else "auto",
        FIREWALL=int(kw["firewall"]),
        SKIP_DNS_CHECK=int(kw["skip_dns_check"]),
        SELF_SIGNED_FALLBACK=int(kw["self_signed_fallback"]),
    )
    shown = dict(domain=domain, port=port, path=path, user=user, password=password)
    return params, shown, auto


def _show_install_plan(kw: dict, shown: dict, auto: list[str]) -> None:
    def mark(name, value):
        return f"{value}  (авто)" if name in auto else str(value)

    _print_table("Параметры установки", [
        ("Сервер", f"{kw['host']} (SSH {kw['user']}@:{kw['ssh_port']})"),
        ("Домен", mark("domain", shown["domain"])),
        ("Порт панели", mark("port", shown["port"])),
        ("Путь панели", mark("path", shown["path"])),
        ("Логин панели", mark("user", shown["user"])),
        ("Пароль панели", "(авто, будет показан в конце)" if "password" in auto else "(задан)"),
        ("Firewall", "ufw, открыты порты VPN: " + (", ".join(kw["open_ports"]) or "—")
                     if kw["firewall"] else "выключен, все порты открыты"),
    ], color="cyan")
    click.echo()


def _finish_install(results: dict, password: str) -> None:
    _print_table("Панель 3X-UI установлена и работает", _panel_rows(results, password))
    click.secho("\n  Сохраните логин и пароль — avtovpn нигде их не хранит.", fg="yellow", bold=True)
    click.echo("  Добавьте VPN-подключение (inbound, например VLESS + Reality на порту 443) в разделе «Inbounds».")
    click.echo()
    check_from_here(results.get("URL", ""), results.get("CERT_TYPE"))


@main.command()
@connection_options
@install_options
@handle_errors
def install(**kw):
    """Установить Docker, certbot, SSL-сертификат и панель 3X-UI на чистый сервер."""
    params, shown, auto = _install_params(kw)
    _show_install_plan(kw, shown, auto)
    with Session(kw) as s:
        results = s.run("install", params)
    _finish_install(results, shown["password"])


@main.command()
@connection_options
@install_options
@click.option("--keep-certs", is_flag=True,
              help="Не удалять сертификат Let's Encrypt (защита от лимитов выпуска при частых переустановках).")
@click.option("--purge", is_flag=True,
              help="Также удалить Docker, certbot (со всеми данными) и swap avtovpn перед установкой.")
@click.option("-y", "--yes", is_flag=True, help="Не спрашивать подтверждение.")
@handle_errors
def reinstall(**kw):
    """Полностью удалить установленную панель (с данными) и установить заново."""
    params, shown, auto = _install_params(kw)
    params.update(KEEP_CERTS=int(kw["keep_certs"]), PURGE=int(kw["purge"]))
    if not kw["yes"]:
        click.confirm(
            f"Панель на {kw['host']} будет удалена вместе со всеми пользователями и подключениями. Продолжить?",
            abort=True,
        )
    _show_install_plan(kw, shown, auto)
    with Session(kw) as s:
        results = s.run("reinstall", params)
    _finish_install(results, shown["password"])


@main.command()
@connection_options
@click.option("--keep-certs", is_flag=True, help="Не удалять сертификат Let's Encrypt.")
@click.option("--purge", is_flag=True, help="Также удалить Docker, certbot (со всеми данными) и swap avtovpn.")
@click.option("-y", "--yes", is_flag=True, help="Не спрашивать подтверждение.")
@handle_errors
def uninstall(**kw):
    """Удалить панель 3X-UI, её данные, сертификат и правила firewall."""
    if not kw["yes"]:
        click.confirm(f"Удалить панель 3X-UI со всеми данными на {kw['host']}?", abort=True)
    with Session(kw) as s:
        s.run("uninstall", dict(KEEP_CERTS=int(kw["keep_certs"]), PURGE=int(kw["purge"])))
    click.secho("\nПанель удалена.", fg="green", bold=True)


@main.command("domain")
@connection_options
@click.option("-d", "--domain", callback=_v_domain,
              help="Новое доменное имя. По умолчанию будет запрошено (предлагается <ip>.sslip.io).")
@click.option("--email", callback=_v_email, help="E-mail для Let's Encrypt.")
@click.option("--skip-dns-check", is_flag=True, help="Не проверять, что домен указывает на IP сервера.")
@click.option("--self-signed-fallback", is_flag=True,
              help="Если Let's Encrypt не выдал сертификат — использовать самоподписанный.")
@handle_errors
def cmd_domain(**kw):
    """Сменить доменное имя панели и перевыпустить SSL-сертификат.

    Если указан тот же домен — сертификат будет принудительно перевыпущен.
    """
    new_domain = kw["domain"]
    if not new_domain:
        default = auto_domain(kw["host"]) if ipaddress.ip_address(kw["host"]).version == 4 else None
        if sys.stdin.isatty():
            new_domain = _v_domain(None, None, click.prompt("Новое доменное имя", default=default))
        elif default:
            new_domain = default
        else:
            raise click.UsageError("Укажите домен через --domain.")
    with Session(kw) as s:
        results = s.run("domain", dict(
            NEW_DOMAIN=new_domain,
            NEW_EMAIL=kw["email"] or "",
            SKIP_DNS_CHECK=int(kw["skip_dns_check"]),
            SELF_SIGNED_FALLBACK=int(kw["self_signed_fallback"]),
        ))
    _print_table("Домен и сертификат обновлены", _panel_rows(results))
    click.echo()
    check_from_here(results.get("URL", ""), results.get("CERT_TYPE"))


@main.command("password")
@connection_options
@click.option("--panel-user", callback=_v_user, help="Новый логин панели. По умолчанию — текущий.")
@click.option("--panel-password", callback=_v_password,
              help="Новый пароль панели. По умолчанию — сгенерировать случайный.")
@handle_errors
def cmd_password(**kw):
    """Сменить пароль (и при желании логин) входа в панель."""
    password = kw["panel_password"] or gen_password()
    with Session(kw) as s:
        results = s.run("password", dict(NEW_USER=kw["panel_user"] or "", NEW_PASS=password))
    _print_table("Пароль панели изменён", [
        ("Адрес панели", results.get("URL", "")),
        ("Логин", results.get("USER", "")),
        ("Пароль", password),
    ])
    click.secho("\n  Сохраните новый пароль — avtovpn нигде его не хранит.", fg="yellow", bold=True)


@main.command("port")
@connection_options
@click.option("--panel-port", type=click.IntRange(1024, 65535), prompt="Новый порт панели",
              help="Новый порт панели (1024–65535).")
@handle_errors
def cmd_port(**kw):
    """Сменить порт панели (firewall обновляется автоматически)."""
    if kw["panel_port"] in (kw["ssh_port"], 80, 443):
        raise click.BadParameter("этот порт зарезервирован под SSH/HTTP/VPN", param_hint="--panel-port")
    with Session(kw) as s:
        results = s.run("port", dict(NEW_PORT=kw["panel_port"]))
    _print_table("Порт панели изменён", _panel_rows(results))
    click.echo()
    check_from_here(results.get("URL", ""), results.get("CERT_TYPE"))


@main.command("restart")
@connection_options
@click.argument("target", type=click.Choice(["panel", "server"]), default="panel")
@click.option("-y", "--yes", is_flag=True, help="Не спрашивать подтверждение перезагрузки сервера.")
@click.option("--wait", "wait_timeout", type=int, default=600, show_default=True,
              help="Сколько секунд ждать возврата сервера после перезагрузки.")
@handle_errors
def cmd_restart(target, **kw):
    """Перезапустить контейнер панели (panel) или весь сервер (server).

    \b
      avtovpn restart panel  -H 203.0.113.10 -u root
      avtovpn restart server -H 203.0.113.10 -u root
    """
    if target == "panel":
        with Session(kw) as s:
            results = s.run("restart-panel")
        _print_table("Панель перезапущена", _panel_rows(results))
        return

    if not kw["yes"]:
        click.confirm(f"Перезагрузить сервер {kw['host']}? VPN будет недоступен 1–3 минуты.", abort=True)
    session = Session(kw)
    with session as s:
        old_boot = s.remote.boot_id()
        s.run("reboot")
    remote = session.remote

    click.secho("Ожидание перезагрузки сервера ...", fg="cyan", bold=True)
    time.sleep(15)
    deadline = time.time() + kw["wait_timeout"]
    while True:
        probe = Remote(remote.host, remote.user, password=remote.password, key_file=remote.key_file,
                       port=remote.port, timeout=10)
        try:
            probe.connect()
            if probe.boot_id() not in ("", old_boot):
                probe.close()
                break
            probe.close()
        except Exception:  # noqa: BLE001 — сервер ещё не поднялся
            probe.close()
        if time.time() > deadline:
            raise RemoteError(
                f"Сервер не вернулся в течение {kw['wait_timeout']} с после перезагрузки.",
                hint="Проверьте сервер через консоль хостинг-провайдера.",
            )
        click.echo(".", nl=False)
        time.sleep(5)
    click.secho("\nСервер снова доступен, проверяю панель ...", fg="cyan", bold=True)

    kw2 = dict(kw, ssh_password=remote.password)
    with Session(kw2) as s:
        results = s.run("status")
    _print_table("Сервер перезагружен, панель работает", _panel_rows(results))


@main.command()
@connection_options
@handle_errors
def status(**kw):
    """Показать состояние сервера и панели, проверить доступность HTTPS."""
    with Session(kw) as s:
        results = s.run("status")
    _print_table("Панель 3X-UI", _panel_rows(results))
    click.echo()
    check_from_here(results.get("URL", ""), results.get("CERT_TYPE"))


@main.command()
@connection_options
@click.argument("operation", type=click.Choice(["open", "close", "list"]))
@click.argument("ports", nargs=-1, callback=_v_ports_list)
@handle_errors
def ports(operation, ports, **kw):
    """Открыть/закрыть порты firewall для VPN-подключений (inbound) или показать правила.

    Нужна, только если firewall включён (install --firewall или avtovpn firewall on).

    \b
      avtovpn ports open  -H 203.0.113.10 -u root 8443 2053/udp
      avtovpn ports close -H 203.0.113.10 -u root 8443
      avtovpn ports list  -H 203.0.113.10 -u root
    """
    if operation in ("open", "close") and not ports:
        raise click.UsageError("Укажите хотя бы один порт.")
    with Session(kw) as s:
        s.run("ports", dict(PORTS_OP=operation, PORTS_LIST=" ".join(ports)))


@main.command("firewall")
@connection_options
@click.argument("operation", type=click.Choice(["on", "off"]))
@handle_errors
def cmd_firewall(operation, **kw):
    """Включить или выключить firewall (ufw) на сервере.

    \b
    off — ufw выключается, все порты открыты: подключения из панели работают сразу.
    on  — ufw включается; разрешаются SSH, 80, порт панели, порты из «ports open»
          и порты, которые панель слушает сейчас. Новые порты потом открывайте
          командой «avtovpn ports open».

    \b
      avtovpn firewall off -H 203.0.113.10 -u root
      avtovpn firewall on  -H 203.0.113.10 -u root
    """
    with Session(kw) as s:
        results = s.run("firewall", dict(FW_OP=operation))
    if results.get("FIREWALL") == "on":
        click.secho("\nFirewall включён.", fg="green", bold=True)
    else:
        click.secho("\nFirewall выключен, все порты сервера открыты.", fg="green", bold=True)


if __name__ == "__main__":
    main()
