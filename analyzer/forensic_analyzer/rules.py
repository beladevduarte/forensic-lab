"""Regras de correlação. Cada achado aponta os eventos que o sustentam, para a pessoa
investigadora conferir na evidência original em vez de confiar na regra."""

from __future__ import annotations

import re
from urllib.parse import unquote_plus
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

from .model import Event, Finding

ADMIN_GROUPS = {"administrators", "administradores", "domain admins", "enterprise admins", "sudo", "wheel", "admin", "root"}

DOWNLOAD = re.compile(r"\b(wget|curl)\b[^|;&]*\bhttps?://", re.IGNORECASE)
PIPE_SHELL = re.compile(r"\b(wget|curl)\b.*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.IGNORECASE)
POWERSHELL_DL = re.compile(r"(Invoke-WebRequest|iwr|DownloadString|DownloadFile|Start-BitsTransfer|certutil.+-urlcache)", re.IGNORECASE)
ENCODED_PS = re.compile(r"powershell(\.exe)?\s.*-(e|enc|encodedcommand)\s", re.IGNORECASE)
CHMOD_X = re.compile(r"chmod\s+(\+x|[0-7]?7[0-7]{2})\s+(?P<file>\S+)")
ANTI_FORENSICS = re.compile(
    r"(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|rm\s+(-\w+\s+)*\S*\.bash_history|shred\s|"
    r"(truncate|>)\s*\S*/var/log/|rm\s+(-\w+\s+)*/var/log/|wevtutil\s+cl|Clear-EventLog)",
    re.IGNORECASE,
)
AUTHORIZED_KEYS = re.compile(r"authorized_keys", re.IGNORECASE)
CRONTAB_CMD = re.compile(r"\bcrontab\b|/etc/cron", re.IGNORECASE)
SYSTEMD_ENABLE = re.compile(r"systemctl\s+enable|/etc/systemd/system/", re.IGNORECASE)
WEBSHELL_PARAM = re.compile(r"[?&](cmd|exec|command|c|shell)=", re.IGNORECASE)
UPLOAD_PATH = re.compile(r"/(uploads?|files|media|tmp|images)/[^?]*\.(php\d?|phtml|jsp|aspx?|cgi|pl)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Thresholds:
    brute_failures: int = 8
    brute_window: timedelta = timedelta(minutes=10)
    success_after_brute: timedelta = timedelta(hours=1)
    spray_users: int = 5
    spray_window: timedelta = timedelta(minutes=30)
    scan_errors: int = 30
    scan_window: timedelta = timedelta(minutes=10)
    followup_window: timedelta = timedelta(hours=6)


Rule = Callable[[list[Event], Thresholds, list[Finding]], list[Finding]]
RULES: list[tuple[str, Rule]] = []


def rule(rule_id: str):
    def wrap(fn: Rule) -> Rule:
        RULES.append((rule_id, fn))
        return fn
    return wrap


def _windows(events: list[Event], size: int, window: timedelta) -> list[list[Event]]:
    """Rajadas de pelo menos size eventos dentro da janela. Uma rajada se estende enquanto
    os eventos seguem próximos, para um ataque longo virar um achado só."""
    out, i, n = [], 0, len(events)
    while i + size <= n:
        if events[i + size - 1].timestamp - events[i].timestamp <= window:
            k = i + size - 1
            while k + 1 < n and events[k + 1].timestamp - events[k].timestamp <= window:
                k += 1
            out.append(events[i:k + 1])
            i = k + 1
        else:
            i += 1
    return out


def _command(e: Event) -> str:
    return str(e.fields.get("command", ""))


def _cmd_events(events: list[Event]) -> list[Event]:
    return [e for e in events if _command(e)]


@rule("FL-001")
def brute_force(events: list[Event], t: Thresholds, _: list[Finding]) -> list[Finding]:
    by_origin: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == "login_failure" and e.ip:
            by_origin[(e.ip, e.host)].append(e)
    out = []
    for (ip, host), fails in by_origin.items():
        for burst in _windows(fails, t.brute_failures, t.brute_window):
            users = sorted({e.user for e in burst})
            minutes = max(1, int((burst[-1].timestamp - burst[0].timestamp).total_seconds() // 60))
            out.append(Finding(
                "FL-001", f"Força bruta de {ip} contra {host or 'o host'}", "high", "T1110.001",
                f"{len(burst)} tentativas de login recusadas em {minutes} min, contra {', '.join(users[:5])}"
                + (f" e mais {len(users) - 5}" if len(users) > 5 else "") + ".",
                burst,
            ))
    return out


@rule("FL-002")
def success_after_brute(events: list[Event], t: Thresholds, found: list[Finding]) -> list[Finding]:
    out = []
    for f in (f for f in found if f.rule_id == "FL-001"):
        ip, host, end = f.events[0].ip, f.events[0].host, f.last_seen
        start = f.first_seen
        hit = next((e for e in events if e.kind == "login_success" and e.ip == ip and e.host == host
                    and start <= e.timestamp <= end + t.success_after_brute), None)
        if hit:
            out.append(Finding(
                "FL-002", f"Acesso obtido por {ip} depois da força bruta", "critical", "T1078",
                f"Login de {hit.user} aceito em {host} a partir da mesma origem que acabara de errar a senha "
                f"{len(f.events)} vezes. Trate a credencial de {hit.user} como comprometida.",
                [*f.events[-3:], hit],
            ))
    return out


@rule("FL-003")
def password_spraying(events: list[Event], t: Thresholds, _: list[Finding]) -> list[Finding]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == "login_failure" and e.ip:
            by_ip[e.ip].append(e)
    out = []
    for ip, fails in by_ip.items():
        i = 0
        for j in range(len(fails)):
            while fails[j].timestamp - fails[i].timestamp > t.spray_window:
                i += 1
            users = {e.user for e in fails[i:j + 1]}
            if len(users) >= t.spray_users:
                window = fails[i:j + 1]
                out.append(Finding(
                    "FL-003", f"Varredura de contas a partir de {ip}", "high", "T1110.003",
                    f"{len(users)} contas diferentes testadas em {len(window)} tentativas: {', '.join(sorted(users)[:8])}.",
                    window,
                ))
                break
    return out


def _compromised(found: list[Finding]) -> list[Event]:
    return [f.events[-1] for f in found if f.rule_id == "FL-002"]


@rule("FL-004")
def privilege_escalation(events: list[Event], t: Thresholds, found: list[Finding]) -> list[Finding]:
    out = []
    for login in _compromised(found):
        sudo = [e for e in events if e.kind == "sudo" and e.user == login.user and e.host == login.host
                and login.timestamp <= e.timestamp <= login.timestamp + t.followup_window]
        if sudo:
            cmds = "; ".join(_command(e) for e in sudo[:3])
            out.append(Finding(
                "FL-004", f"{login.user} usou sudo logo após o acesso suspeito", "high", "T1548.003",
                f"{len(sudo)} comando(s) como {sudo[0].fields.get('run_as', 'root')} na sessão aberta por {login.ip}: {cmds}.",
                [login, *sudo],
            ))
    shells = [e for e in events if e.kind == "sudo" and re.search(r"(^|/)(ba|z|da)?sh$|\bsu\b|\s-i$|-s$", _command(e).strip())]
    seen = {e.ref for f in out for e in f.events}
    shells = [e for e in shells if e.ref not in seen]
    if shells:
        out.append(Finding(
            "FL-005", "Shell interativo de root via sudo", "medium", "T1548.003",
            f"{len(shells)} abertura(s) de shell de root ({', '.join(sorted({e.user for e in shells}))}). "
            "Depois disso, os comandos não aparecem mais no log do sudo.",
            shells,
        ))
    return out


@rule("FL-006")
def ingress_tool_transfer(events: list[Event], t: Thresholds, _: list[Finding]) -> list[Finding]:
    cmds = _cmd_events(events)
    out = []
    for e in cmds:
        c = _command(e)
        if PIPE_SHELL.search(c):
            out.append(Finding("FL-006", "Download executado direto no shell", "high", "T1059.004",
                               f"{e.user or 'Alguém'} em {e.host or e.source} baixou e executou sem gravar: {c[:200]}", [e]))
        elif ENCODED_PS.search(c):
            out.append(Finding("FL-006", "PowerShell com comando codificado", "high", "T1059.001",
                               f"Comando ofuscado em base64 executado em {e.host}: {c[:200]}", [e]))
        elif DOWNLOAD.search(c) or POWERSHELL_DL.search(c):
            # Download seguido de chmod +x no mesmo arquivo é instalação de ferramenta.
            out_flag = re.search(r"(?:-O|-o|--output(?:-document)?=?|>)\s*(\S+)", c)
            url_name = re.search(r"https?://\S+/([^/\s?]+)", c)
            target = out_flag[1] if out_flag else url_name[1] if url_name else ""
            follow = [x for x in cmds if x.timestamp >= e.timestamp and x.timestamp - e.timestamp <= timedelta(minutes=30)
                      and (m := CHMOD_X.search(_command(x))) and target and m["file"].endswith(target.split("/")[-1])]
            if follow:
                out.append(Finding("FL-006", "Ferramenta baixada e tornada executável", "high", "T1105",
                                   f"{target} baixado e marcado como executável em {e.host or e.source}.", [e, *follow[:1]]))
            else:
                out.append(Finding("FL-006", "Download de arquivo pela linha de comando", "medium", "T1105",
                                   f"{e.user or 'Alguém'} baixou um arquivo em {e.host or e.source}: {c[:200]}", [e]))
    return out


@rule("FL-007")
def persistence(events: list[Event], t: Thresholds, _: list[Finding]) -> list[Finding]:
    out = []
    for e in events:
        c = _command(e)
        if e.kind == "user_created":
            out.append(Finding("FL-007", f"Conta criada: {e.user}", "high", "T1136.001",
                               f"Nova conta {e.user} em {e.host}. Confira se havia chamado ou mudança aprovada.", [e]))
        elif e.kind == "crontab_changed" and e.fields.get("action") == "REPLACE":
            out.append(Finding("FL-007", f"Crontab de {e.user} substituído", "high", "T1053.003",
                               f"A tabela de tarefas agendadas de {e.user} em {e.host} foi reescrita.", [e]))
        elif e.kind in ("service_installed", "scheduled_task_created"):
            out.append(Finding("FL-007", "Serviço ou tarefa instalada", "high", "T1543.003",
                               f"{e.message} em {e.host}.", [e]))
        elif c and AUTHORIZED_KEYS.search(c) and re.search(r">>|tee|cp |mv |echo", c):
            out.append(Finding("FL-007", "Chave SSH incluída em authorized_keys", "high", "T1098.004",
                               f"{e.user or 'Alguém'} gravou uma chave de acesso em {e.host or e.source}: {c[:200]}", [e]))
        elif c and e.kind == "command" and CRONTAB_CMD.search(c) and not c.strip().startswith(("crontab -l", "cat ")):
            out.append(Finding("FL-007", "Tarefa agendada pela linha de comando", "medium", "T1053.003",
                               f"{c[:200]}", [e]))
        elif c and SYSTEMD_ENABLE.search(c):
            out.append(Finding("FL-007", "Serviço do systemd criado ou habilitado", "medium", "T1543.002", f"{c[:200]}", [e]))
    return out


@rule("FL-008")
def anti_forensics(events: list[Event], t: Thresholds, _: list[Finding]) -> list[Finding]:
    out = []
    for e in events:
        if e.kind == "log_cleared":
            out.append(Finding("FL-008", f"Log de segurança apagado em {e.host}", "critical", "T1070.001",
                               f"{e.message}. Eventos anteriores a este ponto podem ter sido destruídos; "
                               "procure cópias no coletor central.", [e]))
        elif (c := _command(e)) and ANTI_FORENSICS.search(c):
            out.append(Finding("FL-008", "Tentativa de apagar rastros", "high", "T1070.003",
                               f"{e.user or 'Alguém'} em {e.host or e.source}: {c[:200]}", [e]))
    return out


@rule("FL-009")
def privileged_group(events: list[Event], t: Thresholds, _: list[Finding]) -> list[Finding]:
    return [
        Finding("FL-009", f"{e.user} incluído em grupo privilegiado", "high", "T1098",
                f"{e.message} em {e.host}.", [e])
        for e in events
        if e.kind == "group_member_added" and str(e.fields.get("group", "")).lower() in ADMIN_GROUPS
    ]


@rule("FL-010")
def web_scanning(events: list[Event], t: Thresholds, _: list[Finding]) -> list[Finding]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == "web_request" and 400 <= int(e.fields.get("status", 0)) < 500:
            by_ip[e.ip].append(e)
    out = []
    for ip, errors in by_ip.items():
        for burst in _windows(errors, t.scan_errors, t.scan_window):
            paths = {e.fields["path"].split("?")[0] for e in burst}
            uas = {e.fields.get("ua", "") for e in burst}
            tool = next((u for u in uas if re.search(r"nikto|sqlmap|nuclei|gobuster|dirbuster|ffuf|wpscan|zgrab|masscan", u, re.I)), "")
            out.append(Finding(
                "FL-010", f"Varredura do site a partir de {ip}", "medium", "T1595.002",
                f"{len(burst)} respostas de erro para {len(paths)} caminhos diferentes" + (f", ferramenta identificada: {tool[:60]}" if tool else "") + ".",
                burst[:20] + burst[-5:] if len(burst) > 25 else burst,
            ))
    return out


@rule("FL-011")
def web_shell(events: list[Event], t: Thresholds, _: list[Finding]) -> list[Finding]:
    web = [e for e in events if e.kind == "web_request"]
    uploads = {}
    for e in web:
        if e.fields.get("method") == "POST" and int(e.fields.get("status", 0)) < 400:
            uploads.setdefault(e.ip, []).append(e)
    out = []
    by_script: dict[str, list[Event]] = defaultdict(list)
    for e in web:
        path = str(e.fields.get("path", ""))
        if int(e.fields.get("status", 0)) < 400 and UPLOAD_PATH.search(path) and (WEBSHELL_PARAM.search(path) or e.fields.get("method") == "POST"):
            by_script[path.split("?")[0]].append(e)
    for script, hits in by_script.items():
        prior = [u for u in uploads.get(hits[0].ip, []) if u.timestamp <= hits[0].timestamp and u not in hits][-1:]
        cmds = [unquote_plus(WEBSHELL_PARAM.split(h.fields["path"], 1)[-1].split("&")[0])[:60] for h in hits if WEBSHELL_PARAM.search(h.fields["path"])]
        out.append(Finding(
            "FL-011", f"Web shell em {script}", "critical", "T1505.003",
            f"Script em pasta de upload executado {len(hits)} vez(es) com parâmetro de comando, a partir de "
            f"{', '.join(sorted({h.ip for h in hits}))}" + (f"; envio anterior por POST em {prior[0].fields['path']}" if prior else "") + "."
            + (f" Exemplos: {', '.join(dict.fromkeys(cmds))[:160]}" if cmds else ""),
            [*prior, *hits],
        ))
    return out


@rule("FL-012")
def compromised_account_elsewhere(events: list[Event], t: Thresholds, found: list[Finding]) -> list[Finding]:
    """A conta que caiu num host aparece autenticando em outro: movimento lateral."""
    out = []
    for login in _compromised(found):
        others = [e for e in events if e.kind == "login_success" and e.user.lower() == login.user.lower()
                  and e.host and e.host != login.host and e.timestamp >= login.timestamp]
        if others:
            hosts = sorted({e.host for e in others})
            out.append(Finding(
                "FL-012", f"Conta {login.user} usada em outro host após o comprometimento", "critical", "T1021",
                f"Depois do acesso indevido em {login.host}, a mesma conta autenticou em {', '.join(hosts)}"
                f" a partir de {', '.join(sorted({e.ip for e in others if e.ip}) or ['origem local'])}.",
                [login, *others[:5]],
            ))
    return out


@rule("FL-013")
def same_origin_across_sources(events: list[Event], t: Thresholds, found: list[Finding]) -> list[Finding]:
    """Origem marcada por um achado que também aparece em outra fonte: liga as pontas do incidente."""
    suspicious = {e.ip for f in found for e in f.events if e.ip and f.severity in ("critical", "high", "medium")}
    out = []
    for ip in sorted(suspicious):
        mine = [e for e in events if e.ip == ip]
        sources = sorted({e.source for e in mine})
        if len(sources) >= 2:
            firsts = [next(e for e in mine if e.source == s) for s in sources]
            out.append(Finding(
                "FL-013", f"Origem {ip} presente em {len(sources)} fontes", "high", "",
                f"A mesma origem aparece em {', '.join(sources)}. Primeiro contato: {min(firsts, key=lambda e: e.timestamp).source}.",
                sorted(firsts, key=lambda e: e.timestamp),
            ))
    return out


def sort_key(e: Event) -> tuple:
    source, _, line = e.ref.rpartition(":")
    return (e.timestamp, source, int(line) if line.isdigit() else 0)


def correlate(events: list[Event], thresholds: Thresholds | None = None) -> list[Finding]:
    t = thresholds or Thresholds()
    ordered = sorted((e for e in events if e.kind != "unparsed"), key=sort_key)
    found: list[Finding] = []
    for _, fn in RULES:
        found.extend(fn(ordered, t, found))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(found, key=lambda f: (order[f.severity], f.first_seen))
