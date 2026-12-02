"""SSH-подключение к серверу и запуск серверного агента avtovpn.sh."""
from __future__ import annotations

import shlex
import socket
from importlib import resources
from pathlib import Path
from typing import Callable, Optional

import paramiko

CONFIG_DIR = Path.home() / ".avtovpn"
KNOWN_HOSTS = CONFIG_DIR / "known_hosts"

PromptFn = Callable[[str], Optional[str]]
LineFn = Callable[[str], None]


class RemoteError(Exception):
    """Ошибка подключения/выполнения с подсказкой для пользователя."""

    def __init__(self, message: str, hint: str | None = None):
        super().__init__(message)
        self.hint = hint


def load_agent_script() -> bytes:
    data = (resources.files("avtovpn") / "remote" / "avtovpn.sh").read_bytes()
    # На Windows файл мог получить CRLF — bash такое не выполнит.
    return data.replace(b"\r\n", b"\n")


def to_env(params: dict) -> bytes:
    lines = []
    for key, value in params.items():
        if value is None:
            continue
        if isinstance(value, bool):
            value = int(value)
        lines.append(f"{key}={shlex.quote(str(value))}")
    return ("\n".join(lines) + "\n").encode("utf-8")


class Remote:
    def __init__(
        self,
        host: str,
        user: str,
        password: str | None = None,
        key_file: str | None = None,
        port: int = 22,
        prompt: PromptFn | None = None,
        timeout: float = 20,
    ):
        self.host = host
        self.user = user
        self.password = password
        self.key_file = key_file
        self.port = port
        self.prompt = prompt
        self.timeout = timeout
        self.sudo_password: str | None = None
        self._sudo_prefix = ""
        self.client: paramiko.SSHClient | None = None

    # ------------------------------------------------------------ connect --
    def connect(self) -> None:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        KNOWN_HOSTS.touch(exist_ok=True)
        prompted = False
        while True:
            client = paramiko.SSHClient()
            try:
                client.load_system_host_keys()
            except Exception:
                pass
            client.load_host_keys(str(KNOWN_HOSTS))
            # Trust-on-first-use: ключ сохраняется в ~/.avtovpn/known_hosts.
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            use_keys = self.password is None
            try:
                client.connect(
                    hostname=self.host,
                    port=self.port,
                    username=self.user,
                    password=self.password,
                    key_filename=self.key_file,
                    look_for_keys=use_keys and self.key_file is None,
                    allow_agent=use_keys,
                    timeout=self.timeout,
                    banner_timeout=self.timeout,
                    auth_timeout=self.timeout,
                )
            except paramiko.AuthenticationException as e:
                client.close()
                if not prompted and self.password is None and self.prompt:
                    pw = self.prompt(f"Пароль SSH для {self.user}@{self.host}")
                    if pw:
                        self.password = pw
                        prompted = True
                        continue
                raise RemoteError(
                    f"Ошибка аутентификации SSH для {self.user}@{self.host}: {e}",
                    hint="Проверьте логин и пароль (-p) или путь к ключу (-k).",
                ) from e
            except paramiko.BadHostKeyException as e:
                client.close()
                raise RemoteError(
                    f"Ключ SSH сервера {self.host} изменился!",
                    hint=(
                        "Если сервер переустанавливали — удалите строку с этим адресом "
                        f"из {KNOWN_HOSTS} (и ~/.ssh/known_hosts). Иначе возможна MITM-атака."
                    ),
                ) from e
            except (socket.timeout, TimeoutError) as e:
                client.close()
                raise RemoteError(
                    f"Таймаут подключения к {self.host}:{self.port}",
                    hint="Проверьте IP-адрес, порт SSH (--ssh-port) и что сервер включён.",
                ) from e
            except (paramiko.ssh_exception.NoValidConnectionsError, OSError) as e:
                client.close()
                raise RemoteError(
                    f"Не удалось подключиться к {self.host}:{self.port}: {e}",
                    hint="Проверьте IP-адрес, порт SSH (--ssh-port) и доступность сервера.",
                ) from e
            except paramiko.SSHException as e:
                client.close()
                raise RemoteError(f"Ошибка SSH: {e}") from e
            break
        transport = client.get_transport()
        if transport is not None:
            transport.set_keepalive(20)
        self.client = client

    def close(self) -> None:
        if self.client is not None:
            self.client.close()
            self.client = None

    def __enter__(self) -> "Remote":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # --------------------------------------------------------------- exec --
    def exec(
        self,
        command: str,
        stdin: bytes | None = None,
        on_line: LineFn | None = None,
    ) -> tuple[int, str]:
        """Выполнить команду, вернуть (код возврата, объединённый stdout+stderr)."""
        assert self.client is not None, "not connected"
        transport = self.client.get_transport()
        if transport is None or not transport.is_active():
            raise RemoteError("SSH-соединение разорвано")
        chan = transport.open_session()
        chan.set_combine_stderr(True)
        chan.exec_command(command)
        if stdin:
            chan.sendall(stdin)
        chan.shutdown_write()

        lines: list[str] = []
        buf = b""

        def emit(raw: bytes) -> None:
            text = raw.decode("utf-8", errors="replace").rstrip("\r")
            lines.append(text)
            if on_line:
                on_line(text)

        while True:
            data = chan.recv(65536)
            if not data:
                break
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                emit(line)
        if buf:
            emit(buf)
        code = chan.recv_exit_status()
        chan.close()
        return code, "\n".join(lines)

    # --------------------------------------------------------------- sudo --
    def ensure_root(self) -> None:
        """Подготовить выполнение команд от root (напрямую или через sudo)."""
        if self.user == "root":
            self._sudo_prefix = ""
            return
        code, _ = self.exec("sudo -n true")
        if code == 0:
            self._sudo_prefix = "sudo -n "
            return
        pw = self.password
        if pw is None and self.prompt:
            pw = self.prompt(f"Пароль sudo для {self.user}")
        if not pw:
            raise RemoteError(
                f"Пользователь {self.user} не может выполнять sudo без пароля.",
                hint="Укажите пароль через -p или подключайтесь как root.",
            )
        code, out = self.exec("sudo -S -p '' true", stdin=(pw + "\n").encode())
        if code != 0:
            raise RemoteError(
                f"Не удалось получить права root через sudo: {out.strip() or 'код ' + str(code)}",
                hint=f"Проверьте пароль и что {self.user} входит в группу sudo.",
            )
        self.sudo_password = pw
        self._sudo_prefix = "sudo -S -p '' "

    def boot_id(self) -> str:
        _, out = self.exec("cat /proc/sys/kernel/random/boot_id")
        return out.strip()

    # -------------------------------------------------------------- agent --
    def run_agent(self, action: str, params: dict, on_line: LineFn) -> int:
        """Загрузить avtovpn.sh и параметры во временный каталог и выполнить действие."""
        code, out = self.exec("mktemp -d /tmp/avtovpn.XXXXXXXX")
        workdir = out.strip().splitlines()[-1] if out.strip() else ""
        if code != 0 or not workdir.startswith("/tmp/avtovpn."):
            raise RemoteError(f"Не удалось создать временный каталог на сервере: {out.strip()}")
        qdir = shlex.quote(workdir)
        try:
            for name, data in (("avtovpn.sh", load_agent_script()), ("params.env", to_env(params))):
                code, out = self.exec(f"umask 077 && cat > {qdir}/{name}", stdin=data)
                if code != 0:
                    raise RemoteError(f"Не удалось загрузить {name} на сервер: {out.strip()}")
            command = f"{self._sudo_prefix}bash {qdir}/avtovpn.sh {shlex.quote(action)} {qdir}/params.env"
            stdin = (self.sudo_password + "\n").encode() if self._sudo_prefix.startswith("sudo -S") else None
            code, _ = self.exec(command, stdin=stdin, on_line=on_line)
            return code
        finally:
            try:
                self.exec(f"rm -rf {qdir}")
            except Exception:
                pass
