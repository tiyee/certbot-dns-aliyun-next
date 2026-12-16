"""Check one batch of DNS-01 challenges against Aliyun's authoritative servers."""

import logging
from time import monotonic, sleep

import dns.exception
import dns.flags
import dns.resolver

logger = logging.getLogger(__name__)


def _lifetime(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise dns.exception.Timeout
    return min(2.0, remaining)


class PropagationCheck:
    """Only a complete TXT answer from every assigned server permits an early exit."""

    def __init__(self) -> None:
        self._expected: dict[str, set[bytes]] = {}
        self._servers: dict[str, tuple[str, ...]] = {}
        self._resolvers: dict[str, dns.resolver.Resolver] = {}

    def add(self, name: str, value: str, servers: tuple[str, ...]) -> None:
        self._expected.setdefault(name, set()).add(value.encode("ascii"))
        self._servers[name] = servers

    def _ready(self, name: str, server: str, deadline: float) -> bool:
        if server not in self._resolvers:
            # Use the system resolver only to find the assigned server's addresses.
            host = dns.resolver.resolve_name(
                server.rstrip(".") + ".", search=False, lifetime=_lifetime(deadline)
            )
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = sorted(host.addresses(), key=lambda address: ":" in address)
            resolver.flags = 0  # Disable recursion for the TXT query.
            self._resolvers[server] = resolver

        answer = self._resolvers[server].resolve(
            name + ".", "TXT", search=False, lifetime=_lifetime(deadline)
        )
        if not answer.response.flags & dns.flags.AA or answer.canonical_name != answer.qname:
            return False
        # DNS TXT records may contain multiple character strings in a single value.
        return self._expected[name].issubset(b"".join(record.strings) for record in answer)

    def wait(self, seconds: int) -> None:
        if not seconds or not self._expected:
            return
        if not all(self._servers.values()):
            logger.info("Aliyun nameserver list unavailable, using the configured DNS wait")
            sleep(seconds)
            return

        deadline = monotonic() + seconds
        while monotonic() < deadline:
            try:
                if all(
                    self._ready(name, server, deadline)
                    for name, servers in self._servers.items()
                    for server in servers
                ):
                    logger.info("All TXT challenges are visible on Aliyun authoritative DNS")
                    return
            except (dns.exception.DNSException, OSError, ValueError) as exc:
                # Negative answers and transient failures can both clear during propagation.
                logger.debug("Aliyun DNS check inconclusive (%s)", type(exc).__name__)
            remaining = deadline - monotonic()
            if remaining > 0:
                sleep(min(2.0, remaining))
        logger.info("DNS wait elapsed without confirmation, continuing with ACME validation")
