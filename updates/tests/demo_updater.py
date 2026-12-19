"""Shows the Windows updater with the real program, by hand and without danger.

    updates/.venv/Scripts/python updates/tests/demo_updater.py

A small update server runs on this computer. Everything is installed below
build/demo instead of Program Files, with test keys that are worth nothing. The
program that opens is the real one: do not sign in to your Central with it.
"""

import shutil
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "updates/tests"))

from test_updater import BUILD, UpdaterTest

FILES, PLACE = ROOT / "build/demo-files", ROOT / "build/demo"
MENU = """
Установлено: {version}. Что попробовать?
  1  выпустить исправную версию и обновиться
  2  выпустить версию, которая падает (должна вернуться прежняя)
  3  испортить пакет на сервере (установка должна остановиться)
  4  сервер обновлений выключен
  5  просроченные данные сервера (как будто прошло 5 дней)
  6  вернуть прежнюю версию
  7  запустить программу обычным способом, через Launcher
  0  закончить
> """


class Demo(UpdaterTest):
    def __init__(self):
        super().__init__("test_attacks")  # only its tools are used
        if PLACE.exists():
            shutil.rmtree(PLACE)
        PLACE.mkdir(parents=True)
        self.directory, self.server, self.root, self.cache = PLACE, PLACE / "server", PLACE / "ServerGuard Central", PLACE / "cache"
        self.entries, self.packages, self.number, self.revoked, self.patch = [], {}, 0, [], 0
        self.files = {path.relative_to(FILES).as_posix(): path.read_bytes() for path in FILES.rglob("*")
                      if path.is_file() and "installer" not in path.parts}
        handler = type("Handler", (SimpleHTTPRequestHandler,), {"log_message": lambda *arguments: None})
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(handler, directory=str(self.server)))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{server.server_port}/"

    def make(self, crash=False):
        version = f"1.3.{self.patch}"
        self.patch += 1
        print(f"Собираю пробный пакет {version}, несколько секунд…")
        changed = {"bin/Server.exe": (BUILD / "fake_desktop.exe").read_bytes(), "bin/behavior.txt": b"crash"} if crash else {"demo.txt": version.encode()}
        self.release("app", version, self.files | changed, info={"changelog": {"ru": [f"Пробная версия {version}.", "Вторая строка описания."]}})
        self.publish()

    def updater(self, version):
        names = ("ServerGuardUpdater.exe", "ServerGuardLauncher.exe")
        files = {name: (BUILD / name).read_bytes() for name in names}
        self.release("updater", version, files | {"ServerGuardSetup.exe": files[names[0]]})

    def window(self, *arguments, url=None, days=0):
        now = (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        print("Открыто окно установщика. Ответьте в нём.")
        return subprocess.run([BUILD / "updater_test.exe", "--root", self.root, "--cache", self.cache, "--url", url or self.url, "--now", now, *arguments]).returncode

    def version(self):
        return self.current()["version"] if (self.root / "current.json").exists() else "ничего"

    def spoil(self):
        self.make()
        package = next(path for path in self.server.rglob("*.zip") if f"app-1.3.{self.patch - 1}" in path.name)
        data = bytearray(package.read_bytes())
        data[len(data) // 2] ^= 1
        package.write_bytes(data)

    def run_demo(self):
        self.updater("1.0.0")
        self.make()
        print("Шаг 1: первая установка.")
        self.window()
        while (choice := input(MENU.format(version=self.version())).strip()) != "0":
            if choice in ("1", "2"):
                self.make(crash=choice == "2")
                self.window()
                self.entries = [entry for entry in self.entries if choice == "1" or entry["release"]["version"] != f"1.3.{self.patch - 1}"]
            elif choice == "3":
                self.spoil()
                self.window()
                self.entries.pop()
            elif choice == "4":
                self.window(url="http://127.0.0.1:9/")
            elif choice == "5":
                self.window(days=5)
            elif choice == "6":
                self.window("--rollback")
            elif choice == "7":
                launcher = self.root / "ServerGuardLauncher.exe"
                subprocess.Popen([launcher]) if launcher.exists() else print("Сначала установите программу.")
        self.stop_desktops()
        print(f"Готово. Папку {PLACE} можно удалить.")


if __name__ == "__main__":
    if not (FILES / "bin/Server.exe").exists() or not (BUILD / "updater_test.exe").exists():
        sys.exit("Сначала соберите программу и установщик, см. docs/UPDATE_TESTING.md.")
    Demo().run_demo()
