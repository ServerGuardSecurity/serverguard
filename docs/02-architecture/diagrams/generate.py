#!/usr/bin/env python3
"""Generates the ServerGuard architecture diagrams as editable draw.io files.

    python3 docs/02-architecture/diagrams/generate.py            # writes ServerGuard-diagrams.drawio (one page per diagram) and README.md here
    # optional PNG export, one file per page; rename the output to NN-name.png (see README.md)
    drawio -x -f png -a -o docs/02-architecture/diagrams/ docs/02-architecture/diagrams/ServerGuard-diagrams.drawio

Every diagram (one page of the file) has a title, a legend, trust boundaries (red dashed frames), protocol labels on
the arrows and a description under the drawing. The file can be edited by hand in draw.io;
re-running this script overwrites it, so either edit the data here or stop using the script
once you edit the file by hand.

Only the standard library is used.
"""

from __future__ import annotations

import html
import sys
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---------------------------------------------------------------- styles

NODE = {
    "comp": "rounded=1;whiteSpace=wrap;html=1;fillColor=#dae8fc;strokeColor=#6c8ebf;fontSize=12;",
    "db": "shape=cylinder3;whiteSpace=wrap;html=1;boundedLbl=1;size=12;fillColor=#fff2cc;strokeColor=#d6b656;fontSize=12;",
    "file": "shape=note;whiteSpace=wrap;html=1;size=12;fillColor=#f5f5f5;strokeColor=#666666;fontSize=11;",
    "ext": "rounded=1;whiteSpace=wrap;html=1;fillColor=#e1d5e7;strokeColor=#9673a6;fontSize=12;",
    "actor": "shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;fillColor=#ffffff;strokeColor=#333333;",
    "planned": "rounded=1;whiteSpace=wrap;html=1;dashed=1;fillColor=#f5f5f5;strokeColor=#999999;fontColor=#666666;fontSize=12;",
    "lab": "rounded=1;whiteSpace=wrap;html=1;fillColor=#d5e8d4;strokeColor=#82b366;fontSize=12;",
    "state": "ellipse;whiteSpace=wrap;html=1;fillColor=#dae8fc;strokeColor=#6c8ebf;fontSize=12;",
    "step": "rounded=0;whiteSpace=wrap;html=1;fillColor=#ffffff;strokeColor=#6c8ebf;fontSize=11;align=left;spacingLeft=6;",
    "warn": "rounded=1;whiteSpace=wrap;html=1;fillColor=#f8cecc;strokeColor=#b85450;fontSize=11;",
    "note": "text;html=1;whiteSpace=wrap;align=left;verticalAlign=top;fontSize=11;fontColor=#333333;",
}
GROUP = {
    "trust": "rounded=0;whiteSpace=wrap;html=1;dashed=1;dashPattern=8 4;fillColor=none;strokeColor=#d00000;strokeWidth=2;"
             "verticalAlign=top;align=left;spacingLeft=8;fontColor=#d00000;fontStyle=1;fontSize=12;",
    "zone": "rounded=0;whiteSpace=wrap;html=1;fillColor=#fafafa;strokeColor=#b0b0b0;verticalAlign=top;align=left;"
            "spacingLeft=8;fontStyle=1;fontSize=12;",
    "plannedzone": "rounded=0;whiteSpace=wrap;html=1;dashed=1;fillColor=#fcfcfc;strokeColor=#aaaaaa;verticalAlign=top;"
                   "align=left;spacingLeft=8;fontStyle=3;fontColor=#777777;fontSize=12;",
}
EDGE = {
    "https": "endArrow=block;html=1;strokeColor=#1f5fbf;strokeWidth=2;fontSize=10;labelBackgroundColor=#ffffff;",
    "ssh": "endArrow=block;html=1;strokeColor=#d07000;strokeWidth=2;fontSize=10;labelBackgroundColor=#ffffff;",
    "sql": "endArrow=block;html=1;strokeColor=#8a6d00;strokeWidth=2;fontSize=10;labelBackgroundColor=#ffffff;",
    "local": "endArrow=open;html=1;strokeColor=#555555;fontSize=10;labelBackgroundColor=#ffffff;",
    "planned": "endArrow=open;html=1;dashed=1;strokeColor=#999999;fontColor=#666666;fontSize=10;labelBackgroundColor=#ffffff;",
    "tcp": "endArrow=block;html=1;strokeColor=#2e7d32;strokeWidth=2;fontSize=10;labelBackgroundColor=#ffffff;",
    "alarm": "endArrow=block;html=1;strokeColor=#b85450;strokeWidth=2;dashed=1;fontSize=10;labelBackgroundColor=#ffffff;",
}
LEGEND_NODES = [("comp", "Компонент ServerGuard"), ("db", "Хранилище"), ("ext", "Внешняя система / человек"),
                ("lab", "Agent Lab"), ("planned", "План / не реализовано")]
LEGEND_EDGES = [("https", "HTTPS (TLS + закрепление)"), ("ssh", "SSH"), ("sql", "SQL / PostgreSQL"),
                ("tcp", "TCP (иное)"), ("local", "Локальный вызов / файл"), ("planned", "План")]


@dataclass
class Diagram:
    file: str
    title: str
    description: str
    width: int = 1100
    height: int = 620
    cells: list[str] = field(default_factory=list)
    ids: set[str] = field(default_factory=set)
    auto_height: bool = True
    bottom: int = 0
    _n: int = 0

    def _grow(self, y: int, h: int) -> None:
        self.bottom = max(self.bottom, y + h)

    def _id(self, key: str | None = None) -> str:
        if key:
            if key in self.ids:
                raise ValueError(f"{self.file}: duplicate id {key}")
            self.ids.add(key)
            return key
        self._n += 1
        return f"a{self._n}"

    def group(self, label: str, x: int, y: int, w: int, h: int, kind: str = "zone", key: str | None = None) -> None:
        self._grow(y, h)
        self.cells.append(_vertex(self._id(key), label, GROUP[kind], x, y, w, h))

    def node(self, key: str, label: str, x: int, y: int, w: int = 150, h: int = 56, kind: str = "comp") -> None:
        self._grow(y, h)
        self.cells.append(_vertex(self._id(key), label, NODE[kind], x, y, w, h))

    def text(self, label: str, x: int, y: int, w: int = 300, h: int = 40) -> None:
        self._grow(y, h)
        self.cells.append(_vertex(self._id(), label, NODE["note"], x, y, w, h))

    def edge(self, a: str, b: str, label: str = "", kind: str = "https", extra: str = "",
             points: list[tuple[int, int]] | None = None) -> None:
        for k in (a, b):
            if k not in self.ids:
                raise ValueError(f"{self.file}: unknown node {k}")
        for _, py in points or []:
            self._grow(py, 10)
        i = self._id()
        self.cells.append(
            f'<mxCell id="{i}" value="{_val(label)}" style="{EDGE[kind]}{extra}" edge="1" parent="1" '
            f'source="{a}" target="{b}"><mxGeometry relative="1" as="geometry">{_points(points)}</mxGeometry></mxCell>')

    def arrow(self, x1: int, y: int, x2: int, label: str, kind: str = "https") -> None:
        """Free horizontal arrow (sequence diagrams)."""
        i = self._id()
        self.cells.append(
            f'<mxCell id="{i}" value="{_val(label)}" style="{EDGE[kind]}labelBackgroundColor=none;" edge="1" parent="1">'
            f'<mxGeometry relative="1" as="geometry"><mxPoint x="{x1}" y="{y}" as="sourcePoint"/>'
            f'<mxPoint x="{x2}" y="{y}" as="targetPoint"/><mxPoint x="0" y="-9" as="offset"/></mxGeometry></mxCell>')

    def lifelines(self, names: list[tuple[str, str]], x0: int, dx: int, top: int, bottom: int) -> dict[str, int]:
        xs = {}
        for n, (key, label) in enumerate(names):
            x = x0 + n * dx
            kind = "ext" if key.startswith("ext:") else ("lab" if key.startswith("lab:") else "comp")
            self.node(key.split(":")[-1], label, x - 70, top, 140, 46, kind)
            i = self._id()
            self.cells.append(
                f'<mxCell id="{i}" value="" style="endArrow=none;dashed=1;html=1;strokeColor=#999999;" edge="1" parent="1">'
                f'<mxGeometry relative="1" as="geometry"><mxPoint x="{x}" y="{top + 46}" as="sourcePoint"/>'
                f'<mxPoint x="{x}" y="{bottom}" as="targetPoint"/></mxGeometry></mxCell>')
            xs[key.split(":")[-1]] = x
        return xs

    def page(self) -> str:
        if self.auto_height:
            self.height = max(self.bottom, 420) + 20
        head = [_vertex("title", f"<b>{_esc(self.title)}</b>", "text;html=1;fontSize=18;align=left;verticalAlign=top;",
                        20, 10, self.width - 40, 30, raw=True)]
        body = self.cells + self._legend() + [
            _vertex("desc", _esc(self.description).replace("\n", "<br>"),
                    NODE["note"] + "strokeColor=#cccccc;fillColor=#fbfbfb;spacing=8;", 20, self.height + 10,
                    self.width - 40, 110, raw=True)]
        cells = "".join(head + body)
        return (
            f'<diagram id="{self.file}" name="{_esc(self.title)}">'
            f'<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" '
            f'fold="1" page="1" pageScale="1" pageWidth="{self.width + 260}" pageHeight="{self.height + 140}" math="0" shadow="0">'
            f'<root><mxCell id="0"/><mxCell id="1" parent="0"/>{cells}</root></mxGraphModel></diagram>')

    def xml(self) -> str:
        return f'<mxfile host="generate.py" type="device">{self.page()}</mxfile>\n'

    def _legend(self) -> list[str]:
        x, y = self.width + 20, 50
        out = [_vertex("legend", "<b>Легенда</b>", GROUP["zone"], x, y, 220, 34 + 24 * (len(LEGEND_NODES) + len(LEGEND_EDGES) + 1), raw=True)]
        yy = y + 30
        for kind, label in LEGEND_NODES:
            out.append(_vertex(f"lgn{kind}", "", NODE[kind] if kind != "actor" else NODE["ext"], x + 10, yy, 34, 18))
            out.append(_vertex(f"lgt{kind}", _esc(label), NODE["note"], x + 50, yy - 2, 165, 22, raw=True))
            yy += 24
        out.append(_vertex("lgtrust", "", GROUP["trust"], x + 10, yy, 34, 18))
        out.append(_vertex("lgtrustt", "Граница доверия", NODE["note"], x + 50, yy - 2, 165, 22, raw=True))
        yy += 24
        for kind, label in LEGEND_EDGES:
            out.append(
                f'<mxCell id="lge{kind}" value="" style="{EDGE[kind]}" edge="1" parent="1"><mxGeometry relative="1" as="geometry">'
                f'<mxPoint x="{x + 10}" y="{yy + 9}" as="sourcePoint"/><mxPoint x="{x + 44}" y="{yy + 9}" as="targetPoint"/>'
                f'</mxGeometry></mxCell>')
            out.append(_vertex(f"lget{kind}", _esc(label), NODE["note"], x + 50, yy - 2, 165, 22, raw=True))
            yy += 24
        return out


def _points(points: list[tuple[int, int]] | None) -> str:
    if not points:
        return ""
    return '<Array as="points">' + "".join(f'<mxPoint x="{x}" y="{y}"/>' for x, y in points) + "</Array>"


def _esc(s: str) -> str:
    return html.escape(s, quote=True)


def _val(text: str) -> str:
    """Plain text with newlines -> value attribute of an html=1 cell (escaped twice: XML, then HTML)."""
    return html.escape(html.escape(text, quote=False).replace("\n", "<br>"), quote=True)


def _vertex(i: str, label: str, style: str, x: int, y: int, w: int, h: int, raw: bool = False) -> str:
    """raw: label is already HTML (e.g. <b>…</b>); otherwise it is plain text."""
    value = html.escape(label, quote=True) if raw else _val(label)
    return (f'<mxCell id="{i}" value="{value}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')


# ---------------------------------------------------------------- diagrams

def d01() -> Diagram:
    d = Diagram("01-serverguard-overview", "01. Общая архитектура ServerGuard",
                "Администратор работает в ServerGuard Desktop. Все данные и решения — в Central (FastAPI за Nginx, PostgreSQL). "
                "Агенты на серверах сами подключаются к Central по HTTPS :8000; входящих подключений к агенту нет (кроме необязательной "
                "пересылки TCP 47600 между серверами). SSH используется только Desktop для установки и обновления Central и агентов. "
                "Agent Lab — отдельная программа: контейнеры Incus с агентами, которые подключаются к тому же Central.")
    d.group("Рабочее место администратора", 20, 60, 230, 300, "trust")
    d.node("adm", "Администратор", 105, 100, 40, 60, "actor")
    d.node("desk", "ServerGuard Desktop\nC++/Qt 6.12", 45, 220, 180, 60)
    d.node("cfg", "central_config.dat, ssh_*.dat\nAES-256-GCM + DPAPI/Keychain", 45, 295, 180, 50, "file")
    d.group("Хост Central (Ubuntu 24.04)", 330, 60, 330, 360, "trust")
    d.node("nginx", "Nginx\nHTTPS :8000, limit_req", 420, 100, 160, 56)
    d.node("api", "FastAPI / Uvicorn\n127.0.0.1:8001\nserverguard-auth-api", 420, 200, 160, 70)
    d.node("pg", "PostgreSQL\nserverguard_central", 420, 320, 160, 70, "db")
    d.group("Контролируемые серверы", 740, 60, 340, 220, "trust")
    d.node("ag1", "ServerGuard Agent 1.8.0\nsystemd, root", 755, 100, 150, 60)
    d.node("ag2", "ServerGuard Agent\n(другой сервер)", 955, 100, 115, 60)
    d.node("srv", "ОС Linux: /proc, journald,\n/etc/passwd, authorized_keys", 760, 200, 310, 50, "file")
    d.group("ServerGuard Agent Lab (ноутбук разработчика)", 740, 320, 340, 160, "trust")
    d.node("lab", "Контейнеры Incus\n10.77.0.0/24, NAT", 760, 360, 140, 60, "lab")
    d.node("labag", "Агенты в контейнерах", 920, 360, 140, 60, "lab")
    d.node("wg", "WireGuard / VPN\n(раздел Networks)", 330, 470, 160, 50, "planned")
    d.edge("adm", "desk", "", "local")
    d.edge("desk", "nginx", "HTTPS :8000, Bearer, pinning", "https")
    d.edge("nginx", "api", "HTTP 127.0.0.1:8001", "local")
    d.edge("api", "pg", "psycopg 3, serverguard_app", "sql")
    d.edge("ag1", "nginx", "HTTPS :8000\nheartbeat, telemetry, events", "https")
    d.edge("labag", "nginx", "HTTPS :8000 через NAT", "https")
    d.edge("desk", "ag1", "SSH :22 — установка и обновление агента", "ssh", "exitX=0.5;exitY=1;entryX=0;entryY=0.75;",
           points=[(135, 450), (700, 450), (700, 145)])
    d.edge("ag1", "ag2", "47600", "tcp")
    d.text("TCP 47600 — пересылка relay, выключена по умолчанию", 905, 250, 170, 28)
    d.edge("ag1", "srv", "чтение", "local")
    d.edge("lab", "labag", "", "local")
    return d


def d02() -> Diagram:
    d = Diagram("02-central", "02. Архитектура ServerGuard Central",
                "Nginx завершает TLS (сертификат /etc/serverguard/ssl/serverguard.crt) и ограничивает частоту запросов. "
                "Uvicorn — один процесс на 127.0.0.1:8001. Запрос проходит request_guard (роль Viewer — только чтение, "
                "Idempotency-Key, подтверждение паролем для маршрутов operation_policy). Защищённые операции выполняют функции БД sg_* "
                "(SECURITY DEFINER). Уведомления обрабатывает поток каждые 3 с. Журналы — JSONL в /var/log/serverguard/<запуск>/.")
    d.group("Хост Central", 20, 50, 1060, 560, "trust")
    d.node("ng", "Nginx :8000\nTLS, limit_req auth 30r/m,\napi 50r/s, body 20M", 40, 90, 190, 70)
    d.node("uv", "Uvicorn 127.0.0.1:8001\n(1 процесс)", 280, 90, 170, 60)
    d.node("guard", "request_guard\noperation_policy", 500, 90, 160, 60)
    d.group("FastAPI-приложение (installer/fastapi)", 260, 180, 600, 260, "zone", key="app")
    d.node("auth", "auth_api + sessions\nвход, токены, MFA-ключи", 280, 220, 170, 56)
    d.node("infra", "infrastructure_api\nсерверы, агенты, события", 470, 220, 170, 56)
    d.node("ops", "protected_operations\nподтверждения, ключи", 660, 220, 180, 56)
    d.node("notif", "notifications\n(поток, 3 с)", 280, 300, 170, 56)
    d.node("cmap", "connection_map\nконтроллеры, relay", 470, 300, 170, 56)
    d.node("mail", "mail_api\nSMTP компании", 660, 300, 180, 56)
    d.node("audit", "audit_logger\nrequest_id", 280, 375, 170, 50)
    d.node("life", "lifecycle\nretention", 470, 375, 170, 50)
    d.node("pg", "PostgreSQL serverguard_central\n54 таблицы, 63 функции sg_*", 880, 230, 180, 90, "db")
    d.node("roles", "Роли БД:\nserverguard_owner / _app / _audit", 880, 340, 180, 56, "file")
    d.node("env", "/etc/serverguard/database.env\n/etc/serverguard/ssl/", 40, 470, 210, 50, "file")
    d.node("logs", "/var/log/serverguard/\n<дата_время>/*.jsonl", 280, 470, 170, 50, "file")
    d.node("smtp", "SMTP-сервер", 900, 470, 140, 50, "ext")
    d.node("cli", "Desktop / агенты", 40, 200, 150, 50, "ext")
    d.edge("cli", "ng", "HTTPS :8000", "https")
    d.edge("ng", "uv", "HTTP", "local")
    d.edge("uv", "guard", "", "local")
    d.edge("guard", "app", "", "local")
    d.edge("app", "pg", "psycopg 3:\nтаблицы, функции sg_*", "sql", "exitX=1;exitY=0.35;")
    d.edge("audit", "logs", "", "local")
    d.edge("mail", "smtp", "SMTP/TLS", "tcp")
    d.edge("uv", "env", "чтение DSN", "local", "exitX=0;exitY=0.8;", points=[(250, 140), (250, 450), (145, 450)])
    return d


def d03() -> Diagram:
    d = Diagram("03-agent", "03. Архитектура ServerGuard Agent",
                "systemd запускает /usr/local/lib/serverguard_agent.py (Type=simple, User=root, NoNewPrivileges=true, Restart=always). "
                "Runner раз в секунду решает, какие модули пора запускать; heartbeat — не реже 30 с; очередь событий отправляется раз в 5 с "
                "(после ошибки — через 60 с). Клиент Central проверяет сертификат по закреплённому SHA-256. Состояние — в /var/lib/serverguard-agent.")
    d.group("Контролируемый сервер (root)", 20, 50, 820, 540, "trust")
    d.node("sd", "systemd\nserverguard-agent.service", 40, 90, 170, 56, "ext")
    d.node("main", "serverguard_agent.py\ncli.py", 250, 90, 160, 56)
    d.node("run", "Runner\nтик 1 с, attempt()", 250, 190, 160, 56)
    d.node("mods", "Модули sg_agent.modules\n(discover)", 460, 190, 170, 56)
    d.node("evq", "EventQueue\n≤ 5000, по 100", 250, 290, 160, 56)
    d.node("cen", "central.py\nHTTPS, pinning,\nrotate-token", 460, 290, 170, 66)
    d.node("relay", "relay.py\nTCP 47600", 660, 190, 160, 56)
    d.node("cfg", "/etc/serverguard-agent/\nconfig.json (токен), modules.json", 40, 400, 220, 56, "file")
    d.node("st", "/var/lib/serverguard-agent/\nevents.json, <модуль>.json, relay.json", 280, 400, 240, 56, "file")
    d.node("os", "/proc, journald, pwd,\n~/.ssh/authorized_keys", 600, 400, 200, 56, "file")
    d.node("jr", "journald\njournalctl -u serverguard-agent", 40, 500, 220, 50, "file")
    d.node("central", "ServerGuard Central\n:8000", 900, 290, 160, 60, "ext")
    d.node("peer", "Соседний агент", 900, 190, 160, 56, "ext")
    d.edge("sd", "main", "запуск", "local")
    d.edge("main", "run", "", "local")
    d.edge("run", "mods", "run() по интервалу", "local")
    d.edge("mods", "evq", "events.add()", "local")
    d.edge("run", "cen", "heartbeat ≤ 30 с", "local")
    d.edge("evq", "cen", "каждые 5 с", "local")
    d.edge("cen", "central", "HTTPS :8000", "https")
    d.edge("relay", "peer", "TCP 47600 HMAC", "tcp")
    d.edge("main", "cfg", "", "local")
    d.edge("evq", "st", "атомарная запись", "local")
    d.edge("mods", "os", "чтение", "local", "exitX=1;exitY=0.8;entryX=0.5;entryY=0;", points=[(645, 235), (645, 380), (700, 380)])
    return d


def d04() -> Diagram:
    d = Diagram("04-agent-modules", "04. Модульная структура агента",
                "discover() обходит пакет sg_agent.modules: файл = модуль, папка = группа-переключатель. Имя модуля = путь (security.ports). "
                "Переключатели и интервалы приходят из Central в ответе heartbeat и сохраняются в modules.json. Серые — модули, которых нет.")
    d.node("core", "sg_agent.core.module\nModule, Context, discover()", 420, 60, 220, 60)
    d.node("tel", "telemetry\nпамять, диск, ОС", 40, 190, 150, 60)
    d.node("con", "connections\nping назначенных", 210, 190, 150, 60)
    d.node("rel", "relay\nTCP 47600", 380, 190, 150, 60)
    d.group("security (группа)", 550, 160, 520, 220, "zone")
    d.node("us", "security.users", 570, 200, 150, 50)
    d.node("keys", "security.ssh_keys", 740, 200, 150, 50)
    d.node("log", "security.ssh_logins\n.successful / .failed", 910, 200, 150, 56)
    d.node("ports", "security.ports\nпорты, reverse shell, flood", 570, 290, 200, 60)
    d.node("svc", "services (systemd)", 40, 430, 150, 50, "planned")
    d.node("sshd", "sshd_config", 210, 430, 150, 50, "planned")
    d.node("fim", "целостность файлов", 380, 430, 150, 50, "planned")
    d.node("net", "сеть, маршруты", 550, 430, 150, 50, "planned")
    d.node("time", "время (NTP)", 720, 430, 150, 50, "planned")
    d.node("evq", "EventQueue → /agents/security-events", 820, 60, 230, 50)
    for k in ("tel", "con", "rel", "us", "keys", "log", "ports"):
        d.edge("core", k, "", "local")
    d.edge("us", "evq", "", "local")
    return d


def d05() -> Diagram:
    d = Diagram("05-desktop", "05. Архитектура ServerGuard Desktop",
                "Окна выбираются по роли после входа. ApiClient — единственная точка HTTPS (проверка сертификата по отпечатку, "
                "Authorization, Idempotency-Key, повтор после подтверждения паролем). Токены — только в памяти (AuthSession). "
                "Секреты на диске — SecureConfig (AES-256-GCM, ключ под DPAPI на Windows или в Secret Service на Linux). "
                "SSH (libssh) — для установки Central, агентов и обновлений.")
    d.group("Компьютер администратора", 20, 50, 840, 550, "trust")
    d.node("start", "StartWindow\nязык, установка, вход", 40, 90, 170, 56)
    d.node("login", "LoginWindow\nInvitationWindow", 240, 90, 170, 56)
    d.node("reg", "RegistrationWindow\nAdministratorWindow", 440, 90, 180, 56)
    d.node("main", "MainWindow\nOverview, Events, Assets, Map,\nAccess, Operations, Settings, 🔔", 240, 200, 230, 70)
    d.node("view", "ViewerWindow\nтолько чтение", 500, 200, 160, 56)
    d.node("net", "Networks (WireGuard)", 700, 200, 170, 50, "planned")
    d.node("api", "ApiClient\nQNetworkAccessManager", 240, 320, 180, 56)
    d.node("sess", "AuthSession\nтокены в памяти", 440, 320, 160, 56)
    d.node("pin", "certificatepinning.h", 40, 320, 170, 50)
    d.node("sec", "SecureConfig SGCFG2\nAES-256-GCM", 40, 430, 170, 56)
    d.node("prot", "DPAPI (Windows)\nQtKeychain (Linux)", 40, 520, 170, 50, "ext")
    d.node("ssh", "SshClient, SshHostKey,\nSshIdentity, SshAccess\n(libssh)", 640, 320, 190, 70)
    d.node("inst", "installagent.cpp\nустановка/обновление", 640, 430, 190, 56)
    d.node("upd", "ProgramUpdate\ngh + SHA-256", 440, 430, 160, 56)
    d.node("fido", "WebAuthn (Windows)\nключи безопасности", 240, 430, 170, 56)
    d.node("central", "Central :8000", 900, 270, 150, 50, "ext")
    d.node("servers", "Серверы :22", 900, 430, 150, 50, "ext")
    d.edge("start", "login", "", "local")
    d.edge("start", "reg", "", "local")
    d.edge("login", "main", "по роли", "local")
    d.edge("login", "view", "Viewer", "local")
    d.edge("main", "api", "", "local")
    d.edge("api", "sess", "", "local")
    d.edge("api", "pin", "", "local")
    d.edge("api", "central", "HTTPS :8000", "https", "exitX=0.9;exitY=0;entryX=0;entryY=0.5;", points=[(402, 295)])
    d.edge("sec", "prot", "", "local")
    d.edge("inst", "ssh", "", "local")
    d.edge("ssh", "servers", "SSH :22", "ssh")
    return d


def d06() -> Diagram:
    d = Diagram("06-desktop-central-db-agent", "06. Взаимодействие Desktop, Central, БД и агента",
                "Через API идут все операции с данными: вход, инфраструктура, настройки агента, события, уведомления, защищённые операции. "
                "Desktop никогда не подключается к PostgreSQL напрямую. Через SSH идут только установка/обновление Central и агента, "
                "проверка SSH при добавлении сервера и установка ключа программы. Настройки агента доставляются в ответе на его heartbeat.")
    d.node("desk", "Desktop", 40, 200, 150, 60, "ext")
    d.node("api", "Central API\n/api/v1/*", 380, 200, 170, 70)
    d.node("db", "PostgreSQL", 700, 60, 150, 70, "db")
    d.node("ag", "Агент", 700, 330, 150, 60)
    d.node("os", "Сервер (ОС)", 700, 470, 150, 50, "file")
    d.edge("desk", "api", "HTTPS: login, refresh, infrastructure/*,\nadmin/events, notifications/push, operations", "https")
    d.edge("api", "db", "SQL (serverguard_app)", "sql")
    d.edge("ag", "api", "HTTPS: enroll, heartbeat,\ntelemetry, security-events, ports", "https",
           "exitX=0;exitY=0.5;entryX=0.5;entryY=1;", points=[(455, 360)])
    d.edge("api", "ag", "ответ на heartbeat: configuration\n(модули, интервалы, restart)", "https",
           "exitX=1;exitY=0.5;entryX=0.5;entryY=0;", points=[(775, 235)])
    d.edge("desk", "os", "SSH :22: установка/обновление агента и Central,\nauthorized_keys, sudoers (по согласию)", "ssh",
           "exitX=0.5;exitY=1;entryX=0;entryY=0.5;", points=[(95, 485)])
    d.edge("ag", "os", "чтение", "local")
    d.text("У Desktop нет прямого доступа к PostgreSQL.\nУ агента нет прямого канала к Desktop.", 40, 60, 300, 50)
    return d


def d07() -> Diagram:
    d = Diagram("07-network", "07. Сетевая архитектура лаборатории: текущая и целевая",
                "Сейчас есть один мост sglab0 (10.77.0.0/24, NAT через Wi-Fi хоста, без IPv6, без проброса портов). "
                "Серым — целевые сегменты (не созданы): Corporate IT, ASUP, Industrial DMZ, ASUTP, Security. "
                "Зона ASUTP — без NAT и без прямого пути из Corporate IT; связь только через DMZ и маршрутизатор-контейнер.")
    d.node("inet", "Интернет / ЛВС\n192.168.0.0/24", 40, 60, 170, 56, "ext")
    d.node("central", "ServerGuard Central\n:8000", 40, 180, 170, 56, "ext")
    d.group("Хост (ноутбук) — Ubuntu 26.04", 260, 50, 820, 560, "trust")
    d.node("wlan", "wlp3s0\nDHCP", 290, 80, 120, 50)
    d.node("nft", "nftables inet incus\nmasquerade", 450, 80, 170, 50)
    d.node("ui", "Lab UI 127.0.0.1:8765\nincusd 127.0.0.1:8443", 680, 80, 200, 50, "lab")
    d.group("sglab0 10.77.0.0/24 — Management (существует)", 290, 160, 760, 130, "zone")
    d.node("br", "sglab0 10.77.0.1\ndnsmasq DHCP/DNS", 310, 200, 160, 56, "lab")
    d.node("a1", "agent-1\n10.77.0.45", 500, 200, 120, 56, "lab")
    d.node("a2", "agent-2\n10.77.0.10", 640, 200, 120, 56, "lab")
    d.node("a3", "до 3 запущенных", 780, 200, 120, 56, "lab")
    d.group("Целевые сегменты (план)", 290, 310, 760, 280, "plannedzone")
    d.node("it", "Corporate IT\n10.77.10.0/24", 310, 350, 150, 56, "planned")
    d.node("asup", "ASUP\n10.77.20.0/24", 490, 350, 150, 56, "planned")
    d.node("dmz", "Industrial DMZ\n10.77.25.0/24", 670, 350, 150, 56, "planned")
    d.node("ot", "ASUTP / Industrial\n10.77.30.0/24, без NAT", 850, 350, 170, 56, "planned")
    d.node("secz", "Security\n10.77.40.0/24", 310, 470, 150, 56, "planned")
    d.node("fw", "ot-fw-01\nnftables: 502, 4840", 760, 470, 160, 56, "planned")
    d.edge("inet", "wlan", "", "tcp")
    d.edge("central", "inet", "", "tcp")
    d.edge("wlan", "nft", "", "local")
    d.edge("nft", "br", "NAT", "local")
    d.edge("a1", "br", "", "local")
    d.edge("a2", "br", "", "local")
    d.edge("it", "asup", "ограниченно", "planned")
    d.edge("asup", "dmz", "", "planned")
    d.edge("dmz", "fw", "", "planned")
    d.edge("fw", "ot", "Modbus/OPC UA", "planned")
    return d


def d08() -> Diagram:
    d = Diagram("08-lab", "08. Архитектура ServerGuard Agent Lab",
                "Браузер открывает интерфейс только на 127.0.0.1:8765 (токен, проверка Host/Origin). Бэкенд sglab говорит с Incus только "
                "по REST API 127.0.0.1:8443 с клиентским сертификатом, доверенным лишь для проекта sglab, и дополнительно фильтрует запросы "
                "(guard_body). Команд на хосте не выполняет. Агентов устанавливает ServerGuard Desktop по SSH, как на реальный сервер.")
    d.group("Хост разработчика", 20, 50, 840, 480, "trust")
    d.node("br", "Браузер", 40, 90, 130, 50, "ext")
    d.node("web", "sglab/web.py\n127.0.0.1:8765\nбелый список маршрутов", 210, 80, 190, 70, "lab")
    d.node("lab", "lab.py, servers.py, limits.py,\nsoftware.py, ports.py, agent.py", 440, 80, 230, 70, "lab")
    d.node("api", "incus_api.py\nTLS-клиент, guard_body", 710, 80, 180, 60, "lab")
    d.node("inc", "incusd 6.0.5\n127.0.0.1:8443", 710, 190, 180, 56, "ext")
    d.node("pool", "Пул btrfs sglab\nloop 20 GiB\n(разреженный)", 700, 290, 150, 70, "db")
    d.node("data", "data/: ключи 0600,\nui-token, settings.json", 440, 190, 230, 56, "file")
    d.group("Проект Incus sglab (restricted, unprivileged, без proxy)", 40, 290, 620, 220, "trust")
    d.node("c1", "agent-1\nUbuntu 24.04\n512 MiB, 1 CPU, 4 GiB", 70, 340, 170, 80, "lab")
    d.node("c2", "agent-2", 270, 340, 170, 80, "lab")
    d.node("c3", "…", 470, 340, 160, 80, "lab")
    d.node("ag", "serverguard-agent\n(в контейнере)", 70, 440, 170, 50)
    d.node("desk", "ServerGuard Desktop", 690, 420, 150, 56, "ext")
    d.node("central", "Central :8000", 900, 420, 150, 56, "ext")
    d.edge("br", "web", "HTTP 127.0.0.1", "local")
    d.edge("web", "lab", "", "local")
    d.edge("lab", "api", "", "local")
    d.edge("api", "inc", "HTTPS, клиентский сертификат", "https")
    d.edge("inc", "pool", "", "local")
    d.edge("lab", "data", "", "local")
    d.edge("inc", "c1", "exec, файлы, состояние", "local")
    d.edge("desk", "c2", "SSH :22 (ключ лаборатории)", "ssh")
    d.edge("ag", "central", "HTTPS :8000 через NAT", "https", "exitX=0.5;exitY=1;entryX=0.5;entryY=1;",
           points=[(155, 560), (975, 560)])
    return d


def _planned_grid(d: Diagram, items: list[tuple[str, str]], x0: int, y0: int, cols: int, kind: str = "planned") -> None:
    for n, (k, label) in enumerate(items):
        d.node(k, label, x0 + (n % cols) * 180, y0 + (n // cols) * 90, 160, 60, kind)


def d09() -> Diagram:
    d = Diagram("09-corporate-it", "09. Корпоративная IT-инфраструктура (целевая модель)",
                "Целевая модель для лаборатории, не реализована. Linux-узлы — контейнеры с агентом ServerGuard; Windows и гипервизор — "
                "только на будущем сервере лаборатории (нужны ВМ). На ноутбуке модель запускается частями по 3 контейнера.")
    d.group("Corporate IT 10.77.10.0/24 (план)", 20, 50, 760, 300, "plannedzone")
    _planned_grid(d, [("dc", "dc-01\nSamba AD, DNS"), ("dhcp", "dhcp-01"), ("file", "file-01\nSamba"), ("app", "app-01"),
                      ("db", "db-01\nPostgreSQL"), ("web", "web-01\nnginx"), ("bkp", "bkp-01\nrestic"), ("mon", "mon-01")],
                  40, 90, 4)
    d.node("win", "win-01 Windows Server\n(только ВМ)", 40, 380, 180, 56, "planned")
    d.node("hv", "hv-01 гипервизор\n(только ВМ)", 240, 380, 180, 56, "planned")
    d.node("gw", "gw-01\nмаршрутизатор", 820, 160, 150, 56, "planned")
    d.node("central", "ServerGuard Central", 820, 300, 150, 56, "ext")
    d.edge("app", "db", "PostgreSQL 5432", "planned")
    d.edge("web", "app", "HTTP", "planned")
    d.edge("gw", "central", "HTTPS :8000 (агенты)", "https")
    d.edge("mon", "gw", "", "planned")
    return d


def d10() -> Diagram:
    d = Diagram("10-asup", "10. Архитектура АСУП (целевая модель)",
                "ERP, MES, производственная БД и интеграция — серверы приложений с агентами ServerGuard. "
                "На ноутбуке тяжёлые системы заменяются лёгкими эмуляторами; цель — проверка агента на типичных портах и процессах.")
    d.group("ASUP 10.77.20.0/24 (план)", 20, 50, 820, 330, "plannedzone")
    d.node("erp", "erp-01 ERP\nHTTPS", 40, 100, 160, 60, "planned")
    d.node("mes", "mes-01 MES\nзадания, выпуск", 240, 100, 160, 60, "planned")
    d.node("pdb", "pdb-01\nпроизводственная БД", 440, 100, 160, 60, "planned")
    d.node("int", "int-01 интеграция\nMQTT 1883/8883", 640, 100, 160, 60, "planned")
    d.node("job", "job-01\nтехнологические задания", 240, 240, 160, 60, "planned")
    d.node("acc", "acc-01\nучёт энергоресурсов", 440, 240, 160, 60, "planned")
    d.node("dmz", "Industrial DMZ", 880, 240, 160, 60, "planned")
    d.node("it", "Corporate IT", 880, 100, 160, 60, "planned")
    d.edge("erp", "mes", "REST", "planned")
    d.edge("mes", "pdb", "SQL", "planned")
    d.edge("int", "dmz", "", "planned")
    d.edge("job", "dmz", "рецепты", "planned", "exitX=1;exitY=0.5;")
    d.edge("it", "erp", "", "planned")
    return d


def d11() -> Diagram:
    d = Diagram("11-asutp", "11. Архитектура АСУТП (целевая, эмуляторы)",
                "Уровни по модели Purdue. Только программные эмуляторы в изолированной лаборатории, без связи с реальными устройствами. "
                "Агент ServerGuard ставится на Linux-серверы уровней 2–3; на PLC агент не ставится. Протоколы OT агент не понимает (план).")
    rows = [("l3", "Уровень 3 — DMZ: historian, OPC UA агрегатор, шлюз", 60),
            ("l2", "Уровень 2 — SCADA, HMI, инженерная станция", 180),
            ("l1", "Уровень 1 — PLC / RTU (pymodbus, OpenPLC)", 300),
            ("l0", "Уровень 0 — модель процесса: резервуар L, насос P, клапан V", 420)]
    for k, label, y in rows:
        d.group(label, 20, y, 820, 100, "plannedzone")
    d.node("hist", "hist-01 historian\nPostgreSQL", 40, 95, 160, 56, "planned")
    d.node("opc", "opcua-agg\nOPC UA 4840", 240, 95, 160, 56, "planned")
    d.node("scada", "scada-01\nопрос Modbus", 40, 215, 160, 56, "planned")
    d.node("hmi", "hmi-01 веб-панель", 240, 215, 160, 56, "planned")
    d.node("plc", "plc-sim-01\nModbus/TCP 502", 40, 335, 160, 56, "planned")
    d.node("proc", "L += 2·P − 0.03·V\nтревога L>90, защита L>98", 40, 450, 260, 56, "planned")
    d.node("ag", "Агент ServerGuard\n(уровни 2–3)", 880, 215, 160, 56)
    d.node("central", "Central (через DMZ)", 880, 95, 160, 56, "ext")
    d.edge("scada", "plc", "Modbus/TCP 502", "planned")
    d.edge("hist", "scada", "", "planned")
    d.edge("plc", "proc", "", "planned")
    d.edge("ag", "central", "HTTPS через прокси DMZ", "planned")
    return d


def d12() -> Diagram:
    d = Diagram("12-security", "12. Архитектура безопасности",
                "Механизмы разделены по назначению: транспорт (TLS и закрепление SHA-256), аутентификация (Argon2id, токены, ограничение попыток), "
                "хранение секретов (AES-256-GCM, DPAPI/Secret Service, хеши токенов в БД), разграничение доступа (роли, области, "
                "подтверждение, защищённые операции), журналирование. Серым — интеграции ИБ, которых нет.")
    cols = [("Транспорт", ["TLS через Nginx :8000", "Закрепление SHA-256\n(Desktop, агент)", "Объявленные отпечатки\nдля смены сертификата"]),
            ("Аутентификация", ["Argon2id паролей", "Access 15 мин, refresh\nодноразовый, сеанс 12 ч", "Лимиты попыток,\nблокировка 15 мин"]),
            ("Хранение секретов", ["AES-256-GCM SGCFG2", "DPAPI / Secret Service", "SHA-256 токенов агента\nи регистрации в БД"]),
            ("Доступ", ["8 ролей, области\nadmin_access_grants", "Подтверждение паролем\n10 мин", "Защищённые операции\nsg_*, FIDO2 (Windows)"]),
            ("Журналы", ["audit_logs, audit_events", "JSONL с request_id", "security_events 90 дней"])]
    for c, (name, items) in enumerate(cols):
        x = 20 + c * 210
        d.group(name, x, 50, 200, 320, "zone")
        for r, it in enumerate(items):
            d.node(f"s{c}{r}", it, x + 15, 90 + r * 90, 170, 60)
    d.node("siem", "SIEM-экспорт\nsyslog/CEF", 20, 420, 170, 56, "planned")
    d.node("ids", "IDS/IPS", 230, 420, 170, 56, "planned")
    d.node("fim", "Целостность файлов", 440, 420, 170, 56, "planned")
    d.node("ag", "Агент: users, ssh_keys,\nssh_logins, ports", 650, 420, 200, 56)
    d.text("Границы доверия для этих механизмов показаны на диаграммах 01, 02, 06 и 08.", 20, 490, 600, 24)
    return d


def _seq(file: str, title: str, desc: str, parts: list[tuple[str, str]], msgs: list[tuple[str, str, str, str]],
         dx: int = 260, trust: list[tuple[str, list[str]]] | None = None) -> Diagram:
    d = Diagram(file, title, desc, height=150 + 42 * len(msgs), auto_height=False)
    keys = [k.split(":")[-1] for k, _ in parts]
    for label, members in trust or []:
        cols = [keys.index(m) for m in members]
        x1, x2 = 110 + min(cols) * dx - 95, 110 + max(cols) * dx + 95
        d.group(label, x1, 40, x2 - x1, d.height - 40, "trust")
    xs = d.lifelines(parts, 110, dx, 62, d.height - 10)
    y = 130
    for a, b, label, kind in msgs:
        if a == b:
            d.text("↻ " + label, xs[a] + 8, y - 16, 210, 34)
        else:
            d.arrow(xs[a], y, xs[b], label, kind)
        y += 42
    return d


def d13() -> Diagram:
    return _seq("13-agent-enrollment", "13. Жизненный цикл регистрации агента",
                "Токен регистрации одноразовый, живёт 30 минут, в БД хранится его SHA-256. После регистрации агент получает постоянный "
                "токен, который сменяется раз в 30 дней (rotate-token, старый действует до подтверждения нового). Отзыв — защищённая операция.",
                [("ext:desk", "Desktop"), ("api", "Central API"), ("db", "PostgreSQL"), ("ag", "Агент")],
                [("desk", "api", "POST /infrastructure/servers/{id}/enrollment", "https"),
                 ("api", "db", "server_agents: hash(enrollment_token), 30 мин", "sql"),
                 ("api", "desk", "enrollment_token, certificate_sha256", "https"),
                 ("desk", "ag", "SSH: config.json (URL, отпечаток, токен), юнит", "ssh"),
                 ("ag", "api", "POST /agents/enroll {enrollment_token, hostname}", "https"),
                 ("api", "db", "проверка хеша, выдача agent_token (хеш)", "sql"),
                 ("api", "ag", "agent_token, интервалы", "https"),
                 ("ag", "ag", "config.json: agent_token, удалён enrollment_token", "local"),
                 ("ag", "api", "POST /agents/heartbeat (каждые ≤ 30 с)", "https"),
                 ("api", "ag", "configuration: модули, интервалы, watch, relay", "https"),
                 ("ag", "api", "POST /agents/rotate-token (раз в 30 дней)", "https"),
                 ("desk", "api", "…/agent/revoke/begin → revoke (подтверждение, ключ)", "https"),
                 ("ag", "api", "любой запрос → 401: агент прекращает отправку", "alarm")], trust=[("Хост Central", ["api", "db"]), ("Сервер", ["ag"])])


def d14() -> Diagram:
    return _seq("14-telemetry", "14. Передача телеметрии",
                "Модуль telemetry раз в interval_seconds (5 с) отправляет снимок памяти, диска /, ОС. Central обновляет последнюю запись, "
                "историю (7 дней) и время последнего сигнала, сравнивает с порогами disk_high / memory_high и создаёт события.",
                [("ag", "Агент: telemetry"), ("api", "Central API"), ("db", "PostgreSQL"), ("ext:desk", "Desktop")],
                [("ag", "ag", "/proc/meminfo, statvfs(/), os-release", "local"),
                 ("ag", "api", "POST /agents/telemetry (Bearer agent_token)", "https"),
                 ("api", "db", "server_telemetry_latest, _history; last_heartbeat_at", "sql"),
                 ("api", "db", "порог превышен → security_events disk_high / memory_high", "sql"),
                 ("api", "ag", "{success: true}", "https"),
                 ("desk", "api", "GET /infrastructure/servers (Overview)", "https"),
                 ("api", "desk", "память, диск, онлайн (≤ 90 с)", "https")], trust=[("Сервер", ["ag"]), ("Хост Central", ["api", "db"])])


def d15() -> Diagram:
    return _seq("15-security-events", "15. Обработка событий безопасности",
                "Событие сначала записывается на диск агента, затем отправляется пачками до 100. Central дедуплицирует по event_id, "
                "определяет уровень, не даёт агенту выдать себя за Central. Уведомления строит отдельный обработчик.",
                [("ag", "Агент: модуль"), ("q", "EventQueue"), ("api", "Central API"), ("db", "PostgreSQL"), ("ext:desk", "Desktop")],
                [("ag", "q", "events.add(category, [(type, details)])", "local"),
                 ("q", "q", "event_id, detected_at → events.json", "local"),
                 ("q", "api", "POST /agents/security-events (≤ 100, раз в 5 с)", "https"),
                 ("api", "api", "SECURITY_EVENT_TYPES, префиксы Central → agent.*", "local"),
                 ("api", "db", "INSERT … ON CONFLICT (public_id) DO NOTHING", "sql"),
                 ("api", "q", "received, stored → удалить из очереди", "https"),
                 ("q", "api", "ошибка → повтор через 60 с", "alarm"),
                 ("db", "db", "обработчик уведомлений (3 с)", "local"),
                 ("desk", "api", "GET /admin/events", "https")], dx=200, trust=[("Сервер", ["ag", "q"]), ("Хост Central", ["api", "db"])])


def d16() -> Diagram:
    d = Diagram("16-notifications", "16. Система уведомлений",
                "Источник — таблица security_events. Обработчик (поток, каждые 3 с, по 200 событий) определяет категорию и уровень, "
                "группирует повторы, выбирает получателей по правам, области и личным настройкам. Единственный канал — Desktop: "
                "клиент забирает уведомления и подтверждает показ; неподтверждённые предлагаются повторно (1, 5, 15, 60 мин). Почта — только ручная.")
    d.group("Хост Central", 20, 60, 700, 300, "trust")
    d.node("ev", "security_events", 40, 120, 160, 70, "db")
    d.node("proc", "Обработчик\nкатегория, уровень,\nгруппировка 24 ч", 260, 110, 180, 90)
    d.node("pol", "Политика: уровни, пороги,\nтихие часы", 260, 260, 180, 60, "file")
    d.node("rec", "notification_recipients\nправа, области, настройки", 500, 110, 200, 70, "db")
    d.node("n", "notifications", 40, 260, 160, 56, "db")
    d.node("del", "notification_deliveries", 500, 290, 200, 56, "db")
    d.node("desk", "Desktop 🔔\npush / confirm", 800, 290, 180, 56, "ext")
    d.node("mail", "Автоматическая почта", 800, 400, 180, 56, "planned")
    d.edge("ev", "proc", "", "local")
    d.edge("pol", "proc", "", "local")
    d.edge("proc", "n", "", "sql")
    d.edge("proc", "rec", "", "sql")
    d.edge("rec", "del", "", "sql")
    d.edge("desk", "del", "POST /notifications/push,\n/notifications/push/confirm", "https")
    return d


def d17() -> Diagram:
    d = Diagram("17-lab-container-lifecycle", "17. Жизненный цикл лабораторного контейнера",
                "Создание проверяет лимиты и место (защита от ENOSPC), запуск — число запущенных, RAM лаборатории и резерв RAM хоста. "
                "Сброс пересоздаёт контейнер, сохраняя IP и ключи хоста SSH, но удаляя агента. Удаление требует ввода имени.")
    d.node("new", "Запрос «Создать»\nимя, версия, RAM, CPU, диск, IP", 40, 80, 200, 60, "ext")
    d.node("chk", "check_create\nпределы, ENOSPC, пул", 290, 80, 170, 60, "warn")
    d.node("stop", "Stopped", 520, 80, 120, 60, "state")
    d.node("chks", "check_start\nmax_running, RAM, резерв", 700, 80, 190, 60, "warn")
    d.node("run", "Running", 520, 250, 120, 60, "state")
    d.node("prov", "provision\nпакеты, ключ, sshd, UFW", 290, 250, 170, 60, "lab")
    d.node("reset", "reset: сохранить ключи хоста →\nудалить → создать (тот же IP) →\nprovision → вернуть ключи", 700, 230, 230, 80, "lab")
    d.node("del", "delete (ввод имени)\nтом удалён, known_hosts очищен", 520, 420, 220, 60, "warn")
    d.edge("new", "chk", "", "local")
    d.edge("chk", "stop", "POST /1.0/instances", "https")
    d.edge("stop", "chks", "start", "local")
    d.edge("chks", "run", "", "local", "exitX=0.3;exitY=1;")
    d.edge("run", "prov", "при создании", "local")
    d.edge("run", "stop", "stop", "local", "exitX=0.3;exitY=0;entryX=0.3;entryY=1;")
    d.edge("run", "run", "restart", "local", "exitX=1;exitY=0.8;entryX=1;entryY=0.2;")
    d.edge("run", "reset", "reset", "local")
    d.edge("stop", "del", "", "local", "exitX=0;exitY=1;entryX=0;entryY=0;")
    d.edge("run", "del", "", "local")
    return d


def d18() -> Diagram:
    return _seq("18-agent-deployment", "18. Процесс развёртывания агента",
                "Desktop проверяет ключ хоста до отправки любых секретов, входит ключом программы или выбранным файлом ключа, "
                "при необходимости спрашивает пароль sudo. Шаги [1/5]–[5/5] видны в окне консоли. На повторной установке без нового "
                "токена регистрации config.json сохраняется.",
                [("ext:desk", "Desktop"), ("api", "Central API"), ("srv", "Сервер (SSH)"), ("ag", "Агент")],
                [("desk", "srv", "SSH: проверка ключа хоста (ssh_hosts.dat)", "ssh"),
                 ("desk", "srv", "вход: ключ программы / файл ключа / пароль", "ssh"),
                 ("desk", "api", "POST …/servers/{id}/enrollment", "https"),
                 ("api", "desk", "enrollment_token, отпечатки", "https"),
                 ("desk", "srv", "[1/5] id -u, sudo -n, Python 3", "ssh"),
                 ("desk", "srv", "[2/5] копирование serverguard_agent.py, sg_agent/", "ssh"),
                 ("desk", "srv", "[3/5] config.json, юнит systemd", "ssh"),
                 ("desk", "srv", "[4/5] права, каталоги", "ssh"),
                 ("desk", "srv", "[5/5] daemon-reload, enable, restart", "ssh"),
                 ("srv", "ag", "systemd запускает агента", "local"),
                 ("ag", "api", "POST /agents/enroll → heartbeat", "https")], trust=[("Сервер", ["srv", "ag"])])


def d19() -> Diagram:
    d = Diagram("19-update", "19. Процесс обновления",
                "Три независимых обновления. Desktop: релиз GitHub через gh, проверка SHA-256 архива, замена при следующем запуске. "
                "Central: по SSH пользователем с sudo, сценарий update.sh из комплекта Desktop, миграции migrate.py. "
                "Агент: повторная установка из Desktop с сохранением config.json и токена; systemctl restart.")
    d.group("Desktop", 20, 60, 330, 360, "zone")
    d.node("gh", "GitHub Releases\n(gh)", 40, 100, 150, 56, "ext")
    d.node("sha", "Проверка SHA-256", 200, 100, 130, 56, "warn")
    d.node("pu", "ProgramUpdate\nзамена файлов", 120, 220, 150, 56)
    d.group("Central", 380, 60, 330, 360, "zone")
    d.node("ssh1", "SSH, sudo\n(centralaccessdialog)", 400, 100, 150, 56)
    d.node("upd", "update.sh\nфайлы, venv", 560, 100, 130, 56)
    d.node("mig", "migrate.py\nсхема 1.5.0 → 1.9.0", 400, 220, 150, 56)
    d.node("svc", "restart\nserverguard-auth-api", 560, 220, 130, 56)
    d.group("Агент", 740, 60, 330, 360, "zone")
    d.node("ssh2", "SSH из Desktop", 760, 100, 140, 56)
    d.node("files", "Замена файлов\nconfig.json сохранён", 910, 100, 150, 56)
    d.node("rst", "systemctl restart\n(в лаборатории — нужен\nфикс AppArmor)", 830, 220, 170, 70, "warn")
    d.edge("gh", "sha", "", "https")
    d.edge("sha", "pu", "", "local")
    d.edge("ssh1", "upd", "", "ssh")
    d.edge("upd", "mig", "", "local")
    d.edge("mig", "svc", "", "local")
    d.edge("ssh2", "files", "", "ssh")
    d.edge("files", "rst", "", "local")
    return d


def d20() -> Diagram:
    return _seq("20-central-outage", "20. Потеря связи с Central",
                "Агент копит события на диске (≤ 5000) и повторяет отправку. После трёх неудачных heartbeat модуль relay (если пересылка "
                "включена) определяет причину и передаёт подписанный отчёт соседу на TCP 47600; сосед с работающей связью передаёт его Central. "
                "После восстановления агент отправляет накопленные события и журнал обрыва (central_outage_log).",
                [("ag", "Агент A"), ("ext:peer", "Агент B (сосед)"), ("api", "Central API"), ("ext:desk", "Desktop")],
                [("ag", "api", "heartbeat ✗ (DNS / маршрут / порт / сертификат / таймаут)", "alarm"),
                 ("ag", "ag", "события → events.json, повтор через 60 с", "local"),
                 ("ag", "ag", "3 неудачи → диагностика", "local"),
                 ("ag", "peer", "TCP 47600: отчёт (HMAC, mesh), ≤ 4 звена", "tcp"),
                 ("peer", "api", "POST /agents/relay", "https"),
                 ("api", "desk", "событие «через посредника», затем server_lost", "https"),
                 ("api", "desk", "90 с без сигнала → «не на связи»", "alarm"),
                 ("ag", "api", "связь восстановлена: heartbeat ✓", "https"),
                 ("ag", "api", "накопленные события (по 100)", "https"),
                 ("ag", "api", "central_outage_log", "https"),
                 ("api", "desk", "server_back", "https")], trust=[("Сервер A", ["ag"]), ("Сервер B", ["peer"])])


ALL_IN_ONE = "ServerGuard-diagrams.drawio"

DIAGRAMS = [d01, d02, d03, d04, d05, d06, d07, d08, d09, d10, d11, d12, d13, d14, d15, d16, d17, d18, d19, d20]


def main() -> int:
    index = ["# Диаграммы", "", "PNG — картинки для просмотра, по одной на страницу (`drawio -x -f png -a`). "
             "Номер в таблице = номер страницы в файле draw.io.", "",
             "| № | Диаграмма | Описание |", "|---|---|---|"]
    pages = []
    for make in DIAGRAMS:
        d = make()
        pages.append(d.page())
        name = f"[{d.title[4:]}]({d.file}.png)" if (HERE / f"{d.file}.png").exists() else d.title[4:]
        index.append(f"| {d.file[:2]} | {name} | {d.description} |")
    (HERE / ALL_IN_ONE).write_text(
        '<mxfile host="generate.py" type="device">' + "".join(pages) + "</mxfile>\n", encoding="utf-8")
    index[2:2] = [f"Исходник — один редактируемый файл draw.io, {len(DIAGRAMS)} страниц, по диаграмме на страницу: "
                  f"[{ALL_IN_ONE}]({ALL_IN_ONE}). Его создаёт `generate.py`.", ""]
    (HERE / "README.md").write_text("\n".join(index) + "\n", encoding="utf-8")
    print(f"{len(DIAGRAMS)} diagrams written to {HERE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
