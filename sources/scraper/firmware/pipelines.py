from scrapy.exceptions import DropItem
from scrapy.http import Request
from scrapy.pipelines.files import FilesPipeline

import os
import hashlib
import logging
from urllib import parse as urlparse
import re

logger = logging.getLogger(__name__)

class FirmwarePipeline(FilesPipeline):
    def __init__(self, store_uri, *, crawler):
        super().__init__(store_uri, crawler=crawler)
        self.database = None
        if crawler.settings.get("SQL_SERVER"):
            import psycopg2
            self.database = psycopg2.connect(
                database="firmware", user="firmadyne", host=crawler.settings["SQL_SERVER"],
                password=os.environ.get("FIRMAE_DB_PASSWORD", "firmadyne"),
                port=os.environ.get("FIRMAE_DB_PORT") or None)

    def close_spider(self):
        if self.database is not None:
            self.database.close()

    # overrides function from FilesPipeline
    def file_path(self, request, response=None, info=None, *, item=None):
        extension = os.path.splitext(os.path.basename(
            urlparse.urlsplit(request.url).path))[1]
        return "%s/%s%s" % (request.meta["vendor"],
                            hashlib.sha1(request.url.encode("utf-8")).hexdigest(), extension)

    # overrides function from FilesPipeline
    def get_media_requests(self, item, info):
        # check for mandatory fields
        for x in ["vendor", "url"]:
            if not item.get(x):
                raise DropItem("Missing required field %r" % x)
        if not re.fullmatch(r"[A-Za-z0-9_-]+", item["vendor"]):
            raise DropItem("Invalid vendor directory")

        for x in ("mib", "sdk", "url"):
            if x in item:
                split = urlparse.urlsplit(item[x])
                if split.scheme.lower() not in ("http", "https", "ftp") or not split.hostname:
                    raise DropItem("Unsupported download URL")
                if (split.username or split.password) and not (split.username and split.password):
                    item[x] = split._replace(netloc=split.netloc.rsplit("@", 1)[-1]).geturl()

        # check for filtered url types in path
        url = urlparse.urlparse(item["url"])
        if any(url.path.endswith(x) for x in [".pdf", ".php", ".txt", ".doc", ".rtf", ".docx", ".htm", ".html", ".md5", ".sha1", ".torrent"]):
            raise DropItem("Filtered path extension: %s" % url.path)
        elif any(x in url.path for x in ["driver", "utility", "install", "wizard", "gpl", "login"]):
            raise DropItem("Filtered path type: %s" % url.path)

        # generate list of url's to download
        item[self.files_urls_field] = [item[x]
                                       for x in ["mib", "url"] if x in item]

        # pass vendor so we can generate the correct file path and name
        return [Request(x, meta={"ftp_user": "anonymous", "ftp_password": "chrome@example.com", "vendor": item["vendor"]}) for x in item[self.files_urls_field]]

    # overrides function from FilesPipeline
    def item_completed(self, results, item, info):
        item[self.files_result_field] = []
        if isinstance(item, dict) or self.files_result_field in item.fields:
            item[self.files_result_field] = [x for ok, x in results if ok]

        if self.database:
            cur = None
            try:
                cur = self.database.cursor()
                # create mapping between input URL fields and results for each
                # URL
                status = {key: {"checksum": None, "path": None} for key in ("mib", "sdk", "url")}
                for ok, x in results:
                    for y in ["mib", "url", "sdk"]:
                        # verify URL's are the same after unquoting
                        if ok and y in item and urlparse.unquote(item[y]) == urlparse.unquote(x["url"]):
                            status[y] = x

                if not status["url"]["path"]:
                    logger.warning("Empty filename for image: %s!" % item)
                    return item

                # attempt to find a matching image_id
                cur.execute("SELECT id FROM image WHERE hash=%s",
                            (status["url"]["checksum"], ))
                image_id = cur.fetchone()

                if not image_id:
                    cur.execute("SELECT id FROM brand WHERE name=%s", (item["vendor"], ))
                    brand_id = cur.fetchone()

                    if not brand_id:
                        cur.execute("INSERT INTO brand (name) VALUES (%s) RETURNING id", (item["vendor"], ))
                        brand_id = cur.fetchone()
                        logger.info("Inserted database entry for brand: %d!" % brand_id)

                    brand_id = brand_id[0]
                    cur.execute("INSERT INTO image (filename, description, brand_id, hash) VALUES (%s, %s, %s, %s) RETURNING id",
                                (status["url"]["path"], item.get("description", None), brand_id, status["url"]["checksum"]))
                    image_id = cur.fetchone()
                    logger.info("Inserted database entry for image: %d!" % image_id)
                else:
                    cur.execute("SELECT filename FROM image WHERE hash=%s",
                                (status["url"]["checksum"], ))
                    path = cur.fetchone()

                    logger.info(
                        "Found existing database entry for image: %d!" % image_id)
                    if path[0] != status["url"]["path"]:
                        os.remove(os.path.join(self.store.basedir,
                                               status["url"]["path"]))
                        logger.info("Removing duplicate file: %s!" %
                                    status["url"]["path"])

                image_id = image_id[0]
                # attempt to find a matching product_id
                cur.execute("SELECT id FROM product WHERE iid=%s AND product IS NOT DISTINCT FROM %s AND version IS NOT DISTINCT FROM %s AND build IS NOT DISTINCT FROM %s",
                            (image_id, item.get("product", None), item.get("version", None), item.get("build", None)))
                product_id = cur.fetchone()

                if not product_id:
                    cur.execute("INSERT INTO product (iid, url, mib_filename, mib_url, mib_hash, sdk_filename, sdk_url, sdk_hash, product, version, build, date) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                                (image_id, item["url"], status["mib"]["path"], item.get("mib", None), status["mib"]["checksum"], status["sdk"]["path"], item.get("sdk", None), status["sdk"]["checksum"], item.get("product", None), item.get("version", None), item.get("build", None), item.get("date", None)))
                    product_id = cur.fetchone()
                    logger.info(
                        "Inserted database entry for product: %d!" % product_id)
                else:
                    cur.execute("UPDATE product SET (iid, url, mib_filename, mib_url, mib_hash, sdk_filename, sdk_url, sdk_hash, product, version, build, date) = (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) WHERE id=%s",
                                (image_id, item["url"], status["mib"]["path"], item.get("mib", None), status["mib"]["checksum"], status["sdk"]["path"], item.get("sdk", None), status["sdk"]["checksum"], item.get("product", None), item.get("version", None), item.get("build", None), item.get("date", None), product_id[0]))
                    logger.info("Updated database entry for product: %d!" % product_id)

                self.database.commit()
            except Exception as e:
                self.database.rollback()
                logger.warning("Database connection exception: %s!" % e)
                raise
            finally:
                if cur is not None:
                    cur.close()

        return item
