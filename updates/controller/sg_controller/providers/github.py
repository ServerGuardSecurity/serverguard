"""GitHub Releases. The token needs read access to the contents of one repository and nothing else."""

import json
import re
from pathlib import Path

from . import SourceAsset, SourceError, SourceRelease, copy_exactly, open_url, read_small


class GitHubProvider:
    name = "github"

    def __init__(self, repository: str, token_file: str = "", api: str = "https://api.github.com"):
        if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repository):
            raise ValueError("repository must look like owner/name.")
        self.base = f"{api}/repos/{repository}/releases"
        self.token_file = token_file
        self.pages: dict[int, tuple[str, list]] = {}  # page -> (ETag, answer): an unchanged page is free

    def _headers(self, accept: str) -> dict[str, str]:
        headers = {"Accept": accept, "X-GitHub-Api-Version": "2022-11-28"}
        if self.token_file:
            headers["Authorization"] = "Bearer " + Path(self.token_file).read_text(encoding="ascii").strip()
        return headers

    def _page(self, number: int) -> list:
        etag, known = self.pages.get(number, ("", []))
        headers = self._headers("application/vnd.github+json") | ({"If-None-Match": etag} if etag else {})
        with open_url(f"{self.base}?per_page=100&page={number}", headers) as response:
            if response.status == 304:
                return known
            try:
                answer = json.loads(read_small(response))
            except ValueError:
                raise SourceError("GitHub sent no valid JSON.") from None
            if not isinstance(answer, list):
                raise SourceError("GitHub sent an unexpected answer.")
            self.pages[number] = (response.headers.get("ETag", ""), answer)
            return answer

    def list_releases(self) -> list[SourceRelease]:
        result = []
        for number in range(1, 11):
            page = self._page(number)
            try:
                result += [SourceRelease(self.name, str(int(item["id"])), str(item["tag_name"]), tuple(
                    SourceAsset(str(asset["name"]), int(asset["size"]), str(int(asset["id"]))) for asset in item["assets"]))
                    for item in page if not item["draft"]]
            except (KeyError, TypeError, ValueError):
                raise SourceError("GitHub sent an unexpected answer.") from None
            if len(page) < 100:
                break
        return result

    def download(self, asset: SourceAsset, target) -> None:
        with open_url(f"{self.base}/assets/{asset.locator}", self._headers("application/octet-stream")) as response:
            copy_exactly(response, target, asset.size)
