#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
IONOS Cloud DNS cleanup hook for certbot manual DNS-01 challenge.

This script removes the TXT record created for the ACME DNS-01 challenge
using the IONOS Cloud DNS API (dns.de-fra.ionos.com).

Environment variables (set by certbot):
    CERTBOT_DOMAIN: The domain being authenticated
    CERTBOT_VALIDATION: The validation string for the challenge

Environment variables (set by BunkerWeb):
    IONOS_CLOUD_DNS_TOKEN: Bearer token for IONOS Cloud DNS API
    IONOS_CLOUD_DNS_CREDENTIALS_FILE: Path to credentials file (alternative to token)
"""

from json import dumps, loads
from os import getenv, sep
from os.path import join
from pathlib import Path
from sys import exit as sys_exit, path as sys_path
from traceback import format_exc
from typing import Optional, Tuple
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

for deps_path in [join(sep, "usr", "share", "bunkerweb", *paths) for paths in (("deps", "python"), ("utils",), ("api",), ("db",))]:
    if deps_path not in sys_path:
        sys_path.append(deps_path)

from logger import getLogger  # type: ignore

LOGGER = getLogger("LETS-ENCRYPT.IONOSCLOUD-CLEANUP")
IONOS_CLOUD_DNS_API = "https://dns.de-fra.ionos.com"


def get_token() -> str:
    """Get the IONOS Cloud DNS API token from environment or credentials file."""
    token = getenv("IONOS_CLOUD_DNS_TOKEN", "")
    if token:
        return token

    credentials_file = getenv("IONOS_CLOUD_DNS_CREDENTIALS_FILE", "")
    if credentials_file:
        try:
            creds_path = Path(credentials_file)
            if creds_path.is_file():
                content = creds_path.read_text().strip()
                # Parse INI-style credentials file
                for line in content.split("\n"):
                    line = line.strip()
                    if line.startswith("dns_ionos_token"):
                        # Format: dns_ionos_token = <token>
                        parts = line.split("=", 1)
                        if len(parts) == 2:
                            return parts[1].strip()
        except Exception as e:
            LOGGER.error(f"Failed to read credentials file: {e}")

    raise ValueError("No IONOS Cloud DNS token found. Set IONOS_CLOUD_DNS_TOKEN or IONOS_CLOUD_DNS_CREDENTIALS_FILE")


def api_request(method: str, endpoint: str, token: str, data: Optional[dict] = None) -> Tuple[int, dict]:
    """Make an API request to IONOS Cloud DNS."""
    url = f"{IONOS_CLOUD_DNS_API}{endpoint}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    body = dumps(data).encode("utf-8") if data else None
    request = Request(url, data=body, headers=headers, method=method)

    try:
        with urlopen(request, timeout=30) as response:
            response_body = response.read().decode("utf-8")
            return response.status, loads(response_body) if response_body else {}
    except HTTPError as e:
        response_body = e.read().decode("utf-8")
        LOGGER.debug(f"API error response: {response_body}")
        return e.code, loads(response_body) if response_body else {}
    except URLError as e:
        LOGGER.error(f"URL error: {e}")
        raise


def find_zone_id(token: str, domain: str) -> Optional[str]:
    """Find the zone ID for the given domain.

    For _acme-challenge.sub.example.com, we need to find the zone that
    contains this record. We try progressively shorter domain suffixes.
    """
    # Remove _acme-challenge prefix if present
    if domain.startswith("_acme-challenge."):
        domain = domain[16:]  # len("_acme-challenge.")

    # Try to find the zone by checking progressively shorter domain parts
    domain_parts = domain.split(".")
    for i in range(len(domain_parts) - 1):  # -1 because we need at least 2 parts (e.g., example.com)
        zone_name = ".".join(domain_parts[i:])
        LOGGER.debug(f"Trying to find zone for: {zone_name}")

        status, response = api_request("GET", f"/zones?filter.zoneName={zone_name}", token)
        if status == 200 and response.get("items"):
            for zone in response["items"]:
                if zone.get("properties", {}).get("zoneName") == zone_name:
                    zone_id = zone.get("id")
                    LOGGER.info(f"Found zone {zone_name} with ID {zone_id}")
                    return zone_id

    LOGGER.error(f"Could not find zone for domain {domain}")
    return None


def get_record_name(domain: str, zone_name: str) -> str:
    """Get the record name relative to the zone.

    For _acme-challenge.sub.example.com with zone example.com,
    returns _acme-challenge.sub
    """
    # The domain from certbot is the full domain to validate
    # We need to create _acme-challenge.<domain>
    challenge_domain = f"_acme-challenge.{domain}"

    # Remove the zone suffix to get the record name
    if challenge_domain.endswith(f".{zone_name}"):
        record_name = challenge_domain[: -(len(zone_name) + 1)]
    else:
        record_name = challenge_domain

    return record_name


def find_txt_record(token: str, zone_id: str, record_name: str, validation: str) -> Optional[str]:
    """Find the TXT record ID by name and content."""
    status, response = api_request("GET", f"/zones/{zone_id}/records", token)

    if status != 200:
        LOGGER.error(f"Failed to list records: status={status}, response={response}")
        return None

    for record in response.get("items", []):
        props = record.get("properties", {})
        if (
            props.get("type") == "TXT"
            and props.get("name") == record_name
            and props.get("content") == validation
        ):
            record_id = record.get("id")
            LOGGER.info(f"Found TXT record with ID {record_id}")
            return record_id

    LOGGER.warning(f"TXT record not found: {record_name} = {validation}")
    return None


def delete_txt_record(token: str, zone_id: str, record_id: str) -> bool:
    """Delete a TXT record by ID."""
    LOGGER.info(f"Deleting TXT record with ID {record_id}")
    status, response = api_request("DELETE", f"/zones/{zone_id}/records/{record_id}", token)

    if status in (200, 202, 204):
        LOGGER.info(f"Successfully deleted TXT record {record_id}")
        return True
    else:
        LOGGER.error(f"Failed to delete TXT record: status={status}, response={response}")
        return False


def cleanup_stored_record_id(record_name: str, validation: str) -> Optional[Tuple[str, str]]:
    """Try to read stored record ID from auth hook."""
    record_id_file = Path(f"/tmp/ionoscloud_record_{record_name}_{validation[:8]}.id")
    if record_id_file.is_file():
        try:
            content = record_id_file.read_text().strip()
            zone_id, record_id = content.split(":", 1)
            record_id_file.unlink()  # Clean up the file
            LOGGER.debug(f"Found stored record ID: zone={zone_id}, record={record_id}")
            return zone_id, record_id
        except Exception as e:
            LOGGER.debug(f"Could not read stored record ID: {e}")
    return None


def main():
    status = 0
    try:
        # Get environment variables from certbot
        domain = getenv("CERTBOT_DOMAIN", "")
        validation = getenv("CERTBOT_VALIDATION", "")

        if not domain:
            raise ValueError("CERTBOT_DOMAIN environment variable not set")
        if not validation:
            raise ValueError("CERTBOT_VALIDATION environment variable not set")

        LOGGER.info(f"Cleaning up DNS-01 challenge for domain: {domain}")
        LOGGER.debug(f"Validation string: {validation}")

        # Get API token
        token = get_token()

        # Find the zone ID
        zone_id = find_zone_id(token, domain)
        if not zone_id:
            raise ValueError(f"Could not find DNS zone for domain {domain}")

        # Get zone info to determine record name
        zone_status, zone_response = api_request("GET", f"/zones/{zone_id}", token)
        if zone_status != 200:
            raise ValueError(f"Could not get zone info: {zone_response}")

        zone_name = zone_response.get("properties", {}).get("zoneName", "")
        if not zone_name:
            raise ValueError("Could not determine zone name")

        # Calculate record name
        record_name = get_record_name(domain, zone_name)
        LOGGER.info(f"Zone: {zone_name}, Record name: {record_name}")

        # First, try to use stored record ID from auth hook
        stored = cleanup_stored_record_id(record_name, validation)
        if stored:
            stored_zone_id, record_id = stored
            if delete_txt_record(token, stored_zone_id, record_id):
                LOGGER.info("Successfully cleaned up challenge record using stored ID")
                sys_exit(0)
            # If deletion with stored ID failed, fall through to search

        # Find and delete the TXT record by searching
        record_id = find_txt_record(token, zone_id, record_name, validation)
        if record_id:
            if not delete_txt_record(token, zone_id, record_id):
                raise ValueError("Failed to delete TXT record")
        else:
            LOGGER.warning("TXT record not found, may have been already deleted")

    except Exception as e:
        status = 1
        LOGGER.debug(format_exc())
        LOGGER.error(f"Exception while running certbot-dns-ionoscloud-cleanup.py: {e}")

    sys_exit(status)


if __name__ == "__main__":
    main()
