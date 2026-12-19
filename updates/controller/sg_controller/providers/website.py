"""The future own website: releases/index.json next to the files. The index is not signed, the releases are."""

import json
import urllib.parse

from . import SourceAsset, SourceError, SourceRelease, copy_exactly, open_url, read_small


class WebsiteProvider:
    name = "website"

    def __init__(self, index_url: str):
        self.index_url = index_url

    def list_releases(self) -> list[SourceRelease]:
        with open_url(self.index_url) as response:
            data = read_small(response)
        try:
            index = json.loads(data)
            if index["schema"] != 1:
                raise ValueError
            return [SourceRelease(self.name, str(item["source_id"]), str(item["tag"]), tuple(
                SourceAsset(str(asset["name"]), int(asset["size"]), str(asset["url"])) for asset in item["assets"]))
                for item in index["releases"]]
        except (KeyError, TypeError, ValueError):
            raise SourceError("The index of the website is not valid.") from None

    def download(self, asset: SourceAsset, target) -> None:
        url = urllib.parse.urljoin(self.index_url, asset.locator)
        if urllib.parse.urlsplit(url)[:2] != urllib.parse.urlsplit(self.index_url)[:2]:
            raise SourceError("The index leads to another server.")
        with open_url(url) as response:
            copy_exactly(response, target, asset.size)
