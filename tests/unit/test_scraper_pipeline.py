"""Offline regression checks for the scraper and its optional SQL path."""
import datetime
from unittest.mock import Mock

import pytest


@pytest.fixture
def modules(repo_root, monkeypatch):
    pytest.importorskip("scrapy", minversion="2.17")
    monkeypatch.syspath_prepend(str(repo_root / "sources/scraper"))
    from firmware.loader import FirmwareLoader
    from firmware.pipelines import FirmwarePipeline
    return FirmwareLoader, FirmwarePipeline


def test_loader_and_download_paths(modules):
    from scrapy.exceptions import DropItem
    from scrapy.http import HtmlResponse
    loader_cls, pipeline_cls = modules
    from firmware.items import FirmwareImage
    loader = loader_cls(item=FirmwareImage(), response=HtmlResponse("https://example.org/path/"),
                        date_fmt=["%Y-%m-%d"])
    loader.add_value("date", loader.find_date(["released 2026-02-03"]))
    loader.add_value("product", " router\r\n")
    loader.add_value("url", "firmware.bin")
    loader.add_value("vendor", "sample")
    item = loader.load_item()
    assert item["date"] == datetime.datetime(2026, 2, 3)
    assert item["product"] == "router"
    pipeline = object.__new__(pipeline_cls)
    pipeline.files_urls_field = "file_urls"
    request, = pipeline.get_media_requests(item, None)
    assert request.url == "https://example.org/path/firmware.bin"
    assert pipeline.file_path(request, item=item).startswith("sample/")
    with pytest.raises(DropItem):
        pipeline.get_media_requests(dict(item, vendor="outside/directory"), None)


def test_existing_product_update_uses_product_primary_key(modules):
    pipeline = object.__new__(modules[1])
    pipeline.files_result_field = "files"
    pipeline.database = Mock()
    cur = pipeline.database.cursor.return_value
    cur.fetchone.side_effect = [(7,), ("sample/file.bin",), (29,)]
    item = {"vendor": "sample", "url": "https://example.org/firmware.bin"}
    file = {"url": item["url"], "path": "sample/file.bin", "checksum": "abc"}
    assert pipeline.item_completed([(True, file)], item, None)["files"] == [file]
    sql, params = cur.execute.call_args.args
    assert sql.startswith("UPDATE product") and params[0] == 7 and params[-1] == 29
    pipeline.database.commit.assert_called_once()
    cur.close.assert_called_once()
    pipeline.close_spider()
    pipeline.database.close.assert_called_once()
