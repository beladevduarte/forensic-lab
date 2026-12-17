"""Leitores de log. Cada um devolve eventos em UTC com a referência arquivo:linha da origem.

Linhas que o leitor não entende viram evento "other" em vez de sumir: numa perícia, a
linha do tempo precisa mostrar tudo o que estava no arquivo.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

from .model import Event

MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


def parse_offset(text: str) -> timezone:
    """'-03:00' ou '+0530' para fuso fixo."""
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text.strip())
    if not m:
        raise ValueError(f"deslocamento inválido: {text!r} (use, por exemplo, -03:00)")
    sign = -1 if m[1] == "-" else 1
    return timezone(sign * timedelta(hours=int(m[2]), minutes=int(m[3])))


# --- syslog / auth.log -------------------------------------------------------------------

BSD = re.compile(r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<rest>.*)$")
RFC = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})) (?P<host>\S+) (?P<rest>.*)$")
PROG = re.compile(r"^(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")

SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")
SSH_OK = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:.*?; )?(?:TTY=\S+ ; )?PWD=\S+ ; USER=(?P<as>\S+) ; COMMAND=(?P<cmd>.*)$")
SUDO_FAIL = re.compile(r"^\s*(?P<user>\S+) : .*incorrect password attempts")
USERADD = re.compile(r"new user: name=(?P<user>[^,]+)")
# A linha "to shadow group" repete a mesma inclusão no gshadow; fica de fora.
GROUPADD_MEMBER = re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")
CRONTAB = re.compile(r"^\((?P<user>[^)]+)\) (?P<action>REPLACE|BEGIN EDIT|END EDIT|DELETE)")
CRON_CMD = re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)$")


class SyslogParser:
    name = "syslog"

    def __init__(self, year: int, tz: timezone = UTC):
        self.year = year
        self.tz = tz

    @staticmethod
    def sniff(lines: list[str]) -> bool:
        ok = [line for line in lines if line.strip()]
        return bool(ok) and sum(bool(BSD.match(line) or RFC.match(line)) for line in ok) >= max(1, len(ok) // 2)

    def parse(self, lines: Iterable[str], source: str) -> Iterator[Event]:
        year, last_month = self.year, None
        for n, raw in enumerate(lines, 1):
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            if m := RFC.match(line):
                ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00")).astimezone(UTC)
            elif m := BSD.match(line):
                month = MONTHS[m["mon"]]
                # Sem ano no formato BSD: se o mês voltou (dez -> jan), o ano virou.
                if last_month is not None and month < last_month:
                    year += 1
                last_month = month
                local = datetime.strptime(f"{year}-{month:02d}-{int(m['day']):02d} {m['time']}", "%Y-%m-%d %H:%M:%S")
                ts = local.replace(tzinfo=self.tz).astimezone(UTC)
            else:
                yield Event(f"{source}:{n}", datetime.min.replace(tzinfo=UTC), source, "unparsed", line[:500], raw=line)
                continue
            yield self._classify(f"{source}:{n}", ts, m["host"], m["rest"], source, line)

    def _classify(self, ref: str, ts: datetime, host: str, rest: str, source: str, line: str) -> Event:
        p = PROG.match(rest)
        prog, msg = (p["prog"], p["msg"]) if p else ("", rest)
        ev = Event(ref, ts, source, "other", msg, host=host, raw=line, fields={"program": prog})
        if prog.startswith("sshd"):
            if m := SSH_OK.search(msg):
                ev.kind, ev.user, ev.ip = "login_success", m["user"], m["ip"]
                ev.fields["method"] = m["method"]
                ev.message = f"SSH aceito para {m['user']} ({m['method']})"
            elif m := SSH_FAIL.search(msg):
                ev.kind, ev.user, ev.ip = "login_failure", m["user"], m["ip"]
                ev.message = f"SSH recusado para {m['user']}"
                ev.fields["invalid_user"] = "invalid user" in msg.lower()
            elif m := SSH_INVALID.search(msg):
                # Vem junto com o "Failed password" da mesma tentativa; contar os dois dobraria a força bruta.
                ev.kind, ev.user, ev.ip = "invalid_user", m["user"], m["ip"]
                ev.message = f"SSH com usuário inexistente: {m['user'] or '(vazio)'}"
        elif prog == "sudo":
            if m := SUDO.match(msg):
                ev.kind, ev.user = "sudo", m["user"]
                ev.fields.update(run_as=m["as"], command=m["cmd"])
                ev.message = f"sudo como {m['as']}: {m['cmd']}"
            elif m := SUDO_FAIL.match(msg):
                ev.kind, ev.user = "sudo_failure", m["user"]
        elif prog in ("useradd", "adduser") and (m := USERADD.search(msg)):
            ev.kind, ev.user = "user_created", m["user"].strip()
            ev.message = f"conta criada: {ev.user}"
        elif prog in ("usermod", "gpasswd", "useradd") and (m := GROUPADD_MEMBER.search(msg)):
            ev.kind, ev.user = "group_member_added", m["user"]
            ev.fields["group"] = m["group"]
            ev.message = f"{m['user']} incluído no grupo {m['group']}"
        elif prog == "crontab" and (m := CRONTAB.match(msg)):
            ev.kind, ev.user = "crontab_changed", m["user"]
            ev.fields["action"] = m["action"]
        elif prog in ("CRON", "cron") and (m := CRON_CMD.match(msg)):
            ev.kind, ev.user = "cron_run", m["user"]
            ev.fields["command"] = m["cmd"]
        return ev


# --- access log (combined) ---------------------------------------------------------------

COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


class AccessLogParser:
    name = "access"

    @staticmethod
    def sniff(lines: list[str]) -> bool:
        ok = [line for line in lines if line.strip()]
        return bool(ok) and sum(bool(COMBINED.match(line)) for line in ok) >= max(1, len(ok) // 2)

    def parse(self, lines: Iterable[str], source: str, host: str = "") -> Iterator[Event]:
        for n, raw in enumerate(lines, 1):
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            m = COMBINED.match(line)
            if not m:
                yield Event(f"{source}:{n}", datetime.min.replace(tzinfo=UTC), source, "unparsed", line[:500], raw=line)
                continue
            ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
            status = int(m["status"])
            yield Event(
                f"{source}:{n}", ts, source, "web_request",
                f"{m['method']} {m['path']} {status}",
                host=host, user="" if m["user"] == "-" else m["user"], ip=m["ip"], raw=line,
                fields={"method": m["method"], "path": m["path"], "status": status, "ua": m["ua"] or ""},
            )


# --- Windows (Get-WinEvent exportado em JSON) ---------------------------------------------

WIN_KINDS = {
    4624: "login_success", 4625: "login_failure", 4634: "logoff", 4648: "explicit_credentials",
    4672: "special_privileges", 4688: "process_created", 4697: "service_installed", 4698: "scheduled_task_created",
    4720: "user_created", 4722: "user_enabled", 4724: "password_reset", 4728: "group_member_added",
    4732: "group_member_added", 4756: "group_member_added", 1102: "log_cleared", 7045: "service_installed",
}
LOGON_TYPES = {2: "interativo", 3: "rede", 4: "lote", 5: "serviço", 7: "desbloqueio", 8: "rede em texto claro",
               9: "credenciais novas", 10: "remoto (RDP)", 11: "em cache"}
MS_DATE = re.compile(r"/Date\((-?\d+)\)/")


class WindowsJsonParser:
    """Aceita JSON por linha ou um array, como sai de Get-WinEvent | Select ... | ConvertTo-Json."""

    name = "windows"

    @staticmethod
    def sniff(lines: list[str]) -> bool:
        text = "".join(lines).lstrip()
        return text.startswith(("{", "[")) and ('"Id"' in text or '"EventID"' in text)

    def parse(self, lines: Iterable[str], source: str) -> Iterator[Event]:
        text = "".join(lines)
        stripped = text.lstrip()
        if stripped.startswith("["):
            records = [(i + 1, r) for i, r in enumerate(json.loads(stripped))]
        else:
            records = [(n, json.loads(line)) for n, line in enumerate(text.splitlines(), 1) if line.strip()]
        for n, rec in records:
            yield self._event(f"{source}:{n}", rec, source)

    @staticmethod
    def _time(value) -> datetime:
        if isinstance(value, str) and (m := MS_DATE.search(value)):
            return datetime.fromtimestamp(int(m[1]) / 1000, UTC)
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC)

    def _event(self, ref: str, rec: dict, source: str) -> Event:
        eid = int(rec.get("Id", rec.get("EventID", 0)))
        data = rec.get("EventData") or {}
        kind = WIN_KINDS.get(eid, "other")
        ip = data.get("IpAddress", "")
        ip = "" if ip in ("-", "::1", "127.0.0.1") else ip
        user = data.get("TargetUserName") or data.get("SubjectUserName") or ""
        host = rec.get("MachineName", "")
        msg = str(rec.get("Message", "")).splitlines()[0] if rec.get("Message") else f"evento {eid}"
        fields = {"event_id": eid, **{k: v for k, v in data.items() if isinstance(v, str | int)}}
        if eid in (4624, 4625):
            lt = int(data.get("LogonType", 0) or 0)
            fields["logon_type"] = lt
            verb = "aceito" if eid == 4624 else "recusado"
            msg = f"logon {LOGON_TYPES.get(lt, str(lt))} {verb} para {user}" + (f" de {ip}" if ip else "")
        elif eid in (4728, 4732, 4756):
            member = data.get("MemberName", "") or data.get("MemberSid", "")
            user = member.split(",")[0].removeprefix("CN=") if member.startswith("CN=") else member
            fields["group"] = data.get("TargetUserName", "")
            msg = f"{user} incluído no grupo {fields['group']} por {data.get('SubjectUserName', '')}"
        elif eid == 4720:
            msg = f"conta criada: {user} por {data.get('SubjectUserName', '')}"
        elif eid == 1102:
            user = data.get("SubjectUserName", user)
            msg = f"log de segurança apagado por {user}"
        elif eid == 4688:
            fields["command"] = data.get("CommandLine", "") or data.get("NewProcessName", "")
            user = data.get("SubjectUserName", user)
            msg = f"processo: {fields['command']}"
        elif eid in (7045, 4697):
            msg = f"serviço instalado: {data.get('ServiceName', '')} ({data.get('ImagePath', data.get('ServiceFileName', ''))})"
            fields["command"] = data.get("ImagePath", data.get("ServiceFileName", ""))
        return Event(ref, self._time(rec.get("TimeCreated")), source, kind, msg, host=host, user=user, ip=ip,
                     raw=json.dumps(rec, ensure_ascii=False)[:2000], fields=fields)


# --- histórico do bash com HISTTIMEFORMAT ---------------------------------------------------

HIST_TS = re.compile(r"^#(\d{9,11})$")


class BashHistoryParser:
    """Só histórico com carimbo de tempo (#epoch antes de cada comando); sem ele não há linha do tempo."""

    name = "bash_history"

    def __init__(self, user: str = "", host: str = ""):
        self.user = user
        self.host = host

    @staticmethod
    def sniff(lines: list[str]) -> bool:
        return any(HIST_TS.match(line.strip()) for line in lines[:10])

    def parse(self, lines: Iterable[str], source: str) -> Iterator[Event]:
        ts = None
        for n, raw in enumerate(lines, 1):
            line = raw.rstrip("\r\n")
            if m := HIST_TS.match(line.strip()):
                ts = datetime.fromtimestamp(int(m[1]), UTC)
                continue
            if not line.strip() or ts is None:
                continue
            yield Event(f"{source}:{n}", ts, source, "command", line, host=self.host, user=self.user, raw=line,
                        fields={"command": line})


def read_lines(path: Path) -> list[str]:
    data = path.read_bytes()
    for enc in ("utf-8-sig", "utf-16"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = data.decode("latin-1")
    return text.splitlines(keepends=True)


def parse_file(path: Path, *, year: int, tz: timezone = UTC, kind: str | None = None, host: str = "", user: str = "") -> list[Event]:
    lines = read_lines(path)
    source = path.name
    head = lines[:20]
    chosen = kind or next(
        (p.name for p in (WindowsJsonParser, BashHistoryParser, AccessLogParser, SyslogParser) if p.sniff(head)), None
    )
    if chosen == "windows":
        events = list(WindowsJsonParser().parse(lines, source))
    elif chosen == "bash_history":
        events = list(BashHistoryParser(user=user or _history_owner(path), host=host).parse(lines, source))
    elif chosen == "access":
        events = list(AccessLogParser().parse(lines, source, host=host))
    elif chosen == "syslog":
        events = list(SyslogParser(year, tz).parse(lines, source))
    else:
        raise ValueError(f"{path.name}: formato não reconhecido; informe com --format")
    if host:
        for e in events:
            e.host = e.host or host
    return events


def _history_owner(path: Path) -> str:
    # deploy.bash_history ou home/deploy/.bash_history
    if path.name.endswith(".bash_history") and path.name != ".bash_history":
        return path.name.removesuffix(".bash_history").rstrip(".")
    return path.parent.name if path.name == ".bash_history" else ""
