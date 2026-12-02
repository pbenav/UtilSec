"""GeoIP lookup utility for UtilSec Sentinel, managed via explicit instance lifecycle."""

import os
import logging
from typing import Optional

try:
    import maxminddb
except ImportError:
    maxminddb = None

logger = logging.getLogger("UtilSec.GeoIP")

class GeoIPLookup:
    """Manages connection and lookup against the GeoLite2-Country database."""

    def __init__(self, db_path: Optional[str] = None):
        self.reader: Optional[maxminddb.Database] = None
        
        if maxminddb is None:
            logger.error("maxminddb library not installed. GeoIP disabled.")
            return

        if db_path is None:
            # Resolve relative to this file's directory: ~/Desarrollo/Python/UtilSec/data/GeoLite2-Country.mmdb
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            db_path = os.path.join(base_dir, "data", "GeoLite2-Country.mmdb")
            
        if os.path.exists(db_path):
            try:
                self.reader = maxminddb.open_database(db_path)
                logger.info("GeoIP database successfully loaded from %s", db_path)
            except Exception as e:
                logger.error("Failed to open GeoIP database %s: %s", db_path, e)
        else:
            logger.warning("GeoIP database not found at %s. GeoIP is disabled.", db_path)
            
    def get_country(self, ip: str) -> str:
        """Looks up the ISO country code for a given IP address."""
        if not self.reader:
            return "??"
        try:
            info = self.reader.get(ip)
            # Ensure structure exists before accessing
            if info and 'country' in info and 'iso_code' in info['country']:
                return info['country']['iso_code']
        except Exception:
            # Catch any lookup/parsing error gracefully
            pass
        return "??"

    def close(self):
        """Closes the database reader connection."""
        if self.reader:
            self.reader.close()
            logger.info("GeoIP database connection closed.")

# NOTE: The global singleton 'geoip_lookup' is removed. 
# The caller (sentinel.py) is now responsible for creating and calling .close() on the instance.