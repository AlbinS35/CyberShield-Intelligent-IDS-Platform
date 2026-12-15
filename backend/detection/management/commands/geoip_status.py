"""Report local MMDB GeoIP databases found under GEOIP_PATH and warn if older than 60 days."""

from pathlib import Path
from django.core.management.base import BaseCommand

from detection.enrichment import _get_geoip_dir, inspect_geoip_directory


class Command(BaseCommand):
    help = "Inspect local MMDB GeoIP files in GEOIP_PATH (type, build date, age, >60d warning)."

    def add_arguments(self, parser):
        parser.add_argument("--geoip-path", default=None, help="Override GEOIP_PATH directory")

    def handle(self, *args, **options):
        geo_dir = Path(options["geoip_path"]) if options["geoip_path"] else _get_geoip_dir()
        if geo_dir is None or not geo_dir.exists():
            self.stdout.write("GEOIP_PATH is unset or directory does not exist (status: unavailable).")
            return

        entries = inspect_geoip_directory(geo_dir)
        if not entries:
            self.stdout.write(f"No valid City/ASN/Country .mmdb files found in {geo_dir}.")
            return

        self.stdout.write(f"GeoIP databases in {geo_dir}:")
        for item in entries:
            age_str = f"{item['age_days']}d" if item["age_days"] is not None else "unknown"
            self.stdout.write(
                f"  - {item['file']} | type={item['database_type']} | provider={item['provider']} "
                f"| build_date={item['build_date']} | age={age_str}"
            )
            if item["stale_gt_60_days"]:
                self.stderr.write(
                    f"[WARN] {item['file']} is {item['age_days']} days old (> 60 days). "
                    "Run `python manage.py geoip_update` to refresh."
                )
