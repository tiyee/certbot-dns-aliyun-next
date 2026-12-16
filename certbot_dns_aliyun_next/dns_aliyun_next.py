"""DNS-01 authenticator shared by Certbot 3 and 5."""

import logging
from dataclasses import dataclass
from typing import Any, Callable, Optional

from acme import challenges
from certbot import achallenges, errors
from certbot.display import util as display_util
from certbot.plugins import dns_common

from certbot_dns_aliyun_next.aliyun_client import AliCloudDNSClient
from certbot_dns_aliyun_next.compat import DNSAuthenticator
from certbot_dns_aliyun_next.propagation import PropagationCheck

logger = logging.getLogger(__name__)


def _normalize_name(name: str) -> str:
    name = name.strip().rstrip(".").lower()
    if not name or any(not label or "*" in label for label in name.split(".")):
        raise errors.PluginError("Expected a non-wildcard DNS name")
    try:
        return name.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise errors.PluginError("Invalid DNS name") from exc


class Authenticator(DNSAuthenticator):
    """Use Certbot's base lifecycle, credentials and cross-platform file checks."""

    description = "通过阿里云 DNS API 完成 DNS-01 验证，支持泛域名"
    ttl = 600

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.credentials: Optional[dns_common.CredentialsConfiguration] = None
        self._helper: Optional[_AliCloudDNSHelper] = None
        self._check: Optional[PropagationCheck] = None

    @classmethod
    def add_parser_arguments(
        cls, add: Callable[..., None], default_propagation_seconds: int = 30
    ) -> None:
        add(
            "propagation-seconds",
            type=int,
            default=default_propagation_seconds,
            help="等待阿里云权威 DNS 返回全部 TXT 验证值的最长秒数，设为 0 跳过检查",
        )
        add("credentials", help="阿里云 API 凭证 INI 文件路径")
        add("ttl", type=int, default=600, help="TXT 记录 TTL 秒数（默认 600）")

    def more_info(self) -> str:
        return "通过阿里云 DNS API 创建独立的 TXT 验证记录，仅清理本次创建的记录。"

    def conf(self, var: str) -> Any:
        # Certbot 3–5 hard-code sleep(self.conf(...)) at the end of perform().
        # Skip only that delay, without modifying the shared renewal configuration.
        if var == "propagation-seconds" and self._check is not None:
            return 0
        return super().conf(var)

    def perform(
        self, achalls: list[achallenges.AnnotatedChallenge]
    ) -> list[challenges.ChallengeResponse]:
        check = PropagationCheck()
        self._check = check
        try:
            responses = super().perform(achalls)
        finally:
            self._check = None
        seconds = self.conf("propagation-seconds")
        if responses and seconds:
            display_util.notify(f"Checking Aliyun authoritative DNS for up to {seconds} seconds")
            check.wait(seconds)
        return responses

    def _setup_credentials(self) -> None:
        ttl = self.conf("ttl")
        propagation = super().conf("propagation-seconds")
        if ttl is None or ttl < 1:
            raise errors.PluginError("--dns-aliyun-next-ttl must be at least 1")
        if propagation is None or propagation < 0:
            raise errors.PluginError("--dns-aliyun-next-propagation-seconds must be non-negative")
        if self._helper is not None:
            return
        self.credentials = self._configure_credentials(
            "credentials",
            "阿里云 API 凭证文件路径",
            {
                "access_key_id": "阿里云 AccessKey ID",
                "access_key_secret": "阿里云 AccessKey Secret",
            },
        )
        self.ttl = ttl
        self._helper = _AliCloudDNSHelper(
            self.credentials.conf("access_key_id"),
            self.credentials.conf("access_key_secret"),
            self.credentials.conf("region_id") or "cn-hangzhou",
            self.ttl,
            security_token=self.credentials.conf("security_token"),
        )

    def _get_alicloud_client(self) -> "_AliCloudDNSHelper":
        if self._helper is None:
            raise errors.PluginError("Aliyun DNS credentials have not been configured")
        return self._helper

    def _perform(self, domain: str, validation_name: str, validation: str) -> None:
        name, servers = self._get_alicloud_client().add_txt_record(validation_name, validation)
        if self._check is not None:
            self._check.add(name, validation, servers)

    def _cleanup(self, domain: str, validation_name: str, validation: str) -> None:
        if self._helper is not None:
            self._helper.del_txt_record(validation_name, validation)


def _get_rr_from_record_name(record_name: str, domain: str) -> str:
    record_name, domain = _normalize_name(record_name), _normalize_name(domain)
    if record_name == domain:
        return "@"
    if record_name.endswith("." + domain):
        return record_name[: -len(domain) - 1]
    raise errors.PluginError(f"DNS name {record_name} is outside zone {domain}")


@dataclass
class _RecordLease:
    record_id: str
    created: bool
    users: int = 1


class _AliCloudDNSHelper:
    """Track record ownership by both DNS name and TXT value."""

    def __init__(
        self,
        access_key_id: str,
        access_key_secret: str,
        region_id: str,
        ttl: int,
        *,
        security_token: Optional[str] = None,
    ) -> None:
        self.client = AliCloudDNSClient(
            access_key_id, access_key_secret, region_id, security_token=security_token
        )
        self.ttl = ttl
        self._zones: Optional[dict[str, tuple[str, ...]]] = None
        self._leases: dict[tuple[str, str], _RecordLease] = {}

    def _get_domain_from_record_name(self, record_name: str) -> str:
        record_name = _normalize_name(record_name)
        if self._zones is None:
            # Cache only complete discovery; never guess a zone after an API error.
            zones = self.client.list_zone_nameservers()
            self._zones = {_normalize_name(zone): servers for zone, servers in zones.items()}
        matches = [
            zone for zone in self._zones if record_name == zone or record_name.endswith("." + zone)
        ]
        if not matches:
            raise errors.PluginError(f"No managed Aliyun DNS zone found for {record_name}")
        return max(matches, key=lambda zone: len(zone.split(".")))

    def add_txt_record(self, record_name: str, record_content: str) -> tuple[str, tuple[str, ...]]:
        record_name = _normalize_name(record_name)
        key = (record_name, record_content)
        domain = self._get_domain_from_record_name(record_name)
        servers = self._zones[domain]
        if key in self._leases:
            self._leases[key].users += 1
            return record_name, servers
        rr = _get_rr_from_record_name(record_name, domain)
        records = self.client.get_domain_records(domain, rr, "TXT")
        existing = next((item for item in records if item["value"] == record_content), None)
        record_id = (
            existing["record_id"]
            if existing
            else self.client.add_domain_record(domain, rr, "TXT", record_content, self.ttl)
        )
        self._leases[key] = _RecordLease(record_id, created=existing is None)
        logger.info("TXT challenge ready at %s", record_name)
        return record_name, servers

    def del_txt_record(self, record_name: str, record_content: str) -> None:
        key = (_normalize_name(record_name), record_content)
        lease = self._leases.get(key)
        if lease is None:
            return
        if lease.users == 1 and lease.created:
            try:
                self.client.delete_domain_record(lease.record_id)
            except errors.PluginError as exc:
                logger.warning("Unable to clean TXT record at %s: %s", key[0], exc)
                # Save ownership so a subsequent cleanup can retry the deletion.
                return
            logger.info("Cleaned TXT challenge at %s", key[0])
        lease.users -= 1
        if lease.users == 0:
            del self._leases[key]
