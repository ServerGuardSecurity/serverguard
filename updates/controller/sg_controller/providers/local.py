"""A directory with one subdirectory per release, named like its tag. For tests and for work without the internet."""

from pathlib import Path

from . import SourceAsset, SourceError, SourceRelease, copy_exactly


class LocalDirectoryProvider:
    name = "directory"

    def __init__(self, path: str):
        self.path = Path(path)

    def list_releases(self) -> list[SourceRelease]:
        try:
            return [SourceRelease(self.name, folder.name, folder.name, tuple(
                SourceAsset(file.name, file.stat().st_size, str(file)) for file in sorted(folder.iterdir()) if file.is_file()))
                for folder in sorted(self.path.iterdir()) if folder.is_dir()]
        except OSError as error:
            raise SourceError(f"{self.path} cannot be read: {error}") from None

    def download(self, asset: SourceAsset, target) -> None:
        with open(asset.locator, "rb") as source:
            copy_exactly(source, target, asset.size)
