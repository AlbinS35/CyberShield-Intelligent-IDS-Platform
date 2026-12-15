"""Download and atomically install the free DB-IP City Lite .mmdb database."""

from __future__ import annotations

import gzip
import os
import shutil
import tempfile
from datetime import datetime, timedelta, timezone as dt_timezone
from pathlib import Path
from typing import Any, Dict, Optional

import requests
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

DBIP_CITY_URL_TEMPLATE = "https://download.db-ip.com/free/dbip-city-lite-{ym}.mmdb.gz"


def _month_candidates(now: Optional[datetime] = None) -> tuple[str, str]:
    ref = now or datetime.now(tz=dt_timezone.utc)
    cur_ym = ref.strftime("%Y-%m")
    prev_dt = ref.replace(day=1) - timedelta(days=1)
    prev_ym = prev_dt.strftime("%Y-%m")
    return cur_ym, prev_ym


def download_and_install_dbip_city(
    geoip_dir: Path,
    now: Optional[datetime] = None,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """
    Download dbip-city-lite-<YYYY-MM>.mmdb.gz (falling back to previous month on 404),
    stream to temp file, decompress, verify via maxminddb, and atomically replace.
    """
    import maxminddb

    geoip_dir.mkdir(parents=True, exist_ok=True)
    cur_ym, prev_ym = _month_candidates(now=now)
    resp = None
    used_ym = None
    used_url = None

    for ym in (cur_ym, prev_ym):
        url = DBIP_CITY_URL_TEMPLATE.format(ym=ym)
        r = requests.get(url, stream=True, timeout=timeout)
        if r.status_code == 404:
            r.close()
            continue
        r.raise_for_status()
        resp = r
        used_ym = ym
        used_url = url
        break

    if resp is None or used_ym is None:
        raise RuntimeError(f"DB-IP City Lite download returned 404 for {cur_ym} and {prev_ym}.")

    gz_fd, gz_name = tempfile.mkstemp(prefix="dbip_dl_", suffix=".mmdb.gz", dir=str(geoip_dir))
    os.close(gz_fd)
    gz_path = Path(gz_name)

    tmp_fd, tmp_name = tempfile.mkstemp(prefix="dbip_tmp_", suffix=".mmdb", dir=str(geoip_dir))
    os.close(tmp_fd)
    tmp_mmdb = Path(tmp_name)

    try:
        with resp:
            with gz_path.open("wb") as out_gz:
                for chunk in resp.iter_content(chunk_size=65536):
                    if chunk:
                        out_gz.write(chunk)

        with gzip.open(gz_path, "rb") as gz_in, tmp_mmdb.open("wb") as mmdb_out:
            shutil.copyfileobj(gz_in, mmdb_out)

        # Verify valid MMDB before atomic swap (and close handle cleanly before os.replace)
        with maxminddb.open_database(str(tmp_mmdb)) as reader:
            meta = reader.metadata()
            db_type = str(getattr(meta, "database_type", "") or "")

        dest_path = geoip_dir / "dbip-city-lite.mmdb"
        os.replace(str(tmp_mmdb), str(dest_path))
        return {
            "path": str(dest_path),
            "month": used_ym,
            "url": used_url,
            "database_type": db_type,
        }
    finally:
        gz_path.unlink(missing_ok=True)
        tmp_mmdb.unlink(missing_ok=True)


class Command(BaseCommand):
    help = "Download DB-IP City Lite MMDB into GEOIP_PATH atomically (fallback to previous month on 404)."

    def add_arguments(self, parser):
        parser.add_argument("--geoip-path", default=None, help="Target GEOIP_PATH directory")

    def handle(self, *args, **options):
        raw_dir = options["geoip_path"]
        if not raw_dir:
            if settings.configured:
                raw_dir = str(getattr(settings, "GEOIP_PATH", "") or "").strip()
            else:
                raw_dir = os.environ.get("GEOIP_PATH", "").strip()
        if not raw_dir:
            raise CommandError("GEOIP_PATH is not configured; set GEOIP_PATH or pass --geoip-path.")

        try:
            res = download_and_install_dbip_city(Path(raw_dir))
        except Exception as exc:
            raise CommandError(f"GeoIP update failed: {exc}")

        self.stdout.write(
            self.style.SUCCESS(
                f"Installed {res['path']} (type={res['database_type']}, month={res['month']})."
            )
        )
