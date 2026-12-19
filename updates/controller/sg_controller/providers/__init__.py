"""Places where releases come from. A provider hands over bytes and never decides about trust.

A new source is one class with list_releases() and download(), and one line in create().
"""

import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import BinaryIO, Protocol

CHUNK = 1024 * 1024


class SourceError(Exception):
    """The source is unreachable or answers nonsense. Tried again later, says nothing about a release."""


@dataclass(frozen=True)
class SourceAsset:
    name: str
    size: int
    locator: str  # understood by the provider alone


@dataclass(frozen=True)
class SourceRelease:
    provider: str
    source_id: str  # never changes and is never reused
    tag: str
    assets: tuple[SourceAsset, ...]


class SourceProvider(Protocol):
    name: str

    def list_releases(self) -> list[SourceRelease]: ...

    def download(self, asset: SourceAsset, target: BinaryIO) -> None: ...


class _Redirect(urllib.request.HTTPRedirectHandler):
    """GitHub answers downloads with the address of a storage server: it must not see the token."""

    def redirect_request(self, request, response, code, message, headers, url):
        check_url(url)
        new = super().redirect_request(request, response, code, message, headers, url)
        if new is not None and urllib.parse.urlsplit(url)[:2] != urllib.parse.urlsplit(request.full_url)[:2]:
            new.remove_header("Authorization")
        return new


_opener = urllib.request.build_opener(_Redirect)


def check_url(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname == "127.0.0.1"):
        raise SourceError(f"Only HTTPS addresses are used, not {parts.scheme}://{parts.hostname}.")


def open_url(url: str, headers: dict[str, str] | None = None):
    check_url(url)
    host = urllib.parse.urlsplit(url).hostname
    request = urllib.request.Request(url, headers={"User-Agent": "ServerGuard-Update-Controller"} | (headers or {}))
    try:
        return _opener.open(request, timeout=60)
    except urllib.error.HTTPError as error:
        if error.code == 304:
            return error
        error.close()
        raise SourceError(f"{host} answered {error.code}.") from None
    except (OSError, ValueError) as error:
        raise SourceError(f"{host} is unreachable: {error}") from None


def read_small(response, limit: int = 16 * 1024 * 1024) -> bytes:
    try:
        data = response.read(limit + 1)
    except OSError as error:
        raise SourceError(f"The connection broke: {error}") from None
    if len(data) > limit:
        raise SourceError("The answer is too large.")
    return data


def copy_exactly(source, target: BinaryIO, size: int) -> None:
    """Never reads more than announced."""
    left = size
    while left:
        try:
            data = source.read(min(CHUNK, left))
        except OSError as error:
            raise SourceError(f"The connection broke: {error}") from None
        if not data:
            raise SourceError("The download ended too early.")
        target.write(data)
        left -= len(data)
    if source.read(1):
        raise SourceError("The file is larger than announced.")


def create(settings: dict) -> SourceProvider:
    from .github import GitHubProvider
    from .local import LocalDirectoryProvider
    from .website import WebsiteProvider

    kinds = {"github": GitHubProvider, "website": WebsiteProvider, "directory": LocalDirectoryProvider}
    return kinds[settings["type"]](**{name: value for name, value in settings.items() if name not in ("type", "enabled")})
