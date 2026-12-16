import logging
from types import SimpleNamespace
from unittest.mock import Mock

import dns.exception
import dns.flags
import dns.message
import dns.resolver
import dns.rrset
import pytest

from certbot_dns_aliyun_next import propagation
from certbot_dns_aliyun_next.propagation import PropagationCheck

NAME = "_acme-challenge.example.com"
SERVERS = ("ns1.alidns.com", "ns2.alidns.com.")


@pytest.fixture
def clock(monkeypatch):
    clock = SimpleNamespace(now=0.0, sleeps=[])

    def sleep(seconds):
        clock.sleeps.append(seconds)
        clock.now += seconds

    monkeypatch.setattr(propagation, "monotonic", lambda: clock.now)
    monkeypatch.setattr(propagation, "sleep", sleep)
    return clock


@pytest.fixture
def lookup(monkeypatch):
    def addresses(name, **kwargs):
        address = {"ns1.alidns.com.": "192.0.2.1", "ns2.alidns.com.": "192.0.2.2"}[name]
        return SimpleNamespace(addresses=lambda: [address])

    lookup = Mock(side_effect=addresses)
    monkeypatch.setattr(dns.resolver, "resolve_name", lookup)
    return lookup


def answer(*values, name=NAME, authoritative=True, alias=None):
    query = dns.message.make_query(name + ".", "TXT")
    response = dns.message.make_response(query)
    if authoritative:
        response.flags |= dns.flags.AA
    if alias:
        response.answer.append(dns.rrset.from_text(name + ".", 60, "IN", "CNAME", alias + "."))
    response.answer.append(dns.rrset.from_text((alias or name) + ".", 60, "IN", "TXT", *values))
    return dns.message.from_wire(response.to_wire())


def test_all_values_must_coexist_on_each_server(clock, lookup, monkeypatch):
    check = PropagationCheck()
    check.add(NAME, "apex", SERVERS)
    check.add(NAME, "wildcard", SERVERS)
    check.add(NAME, "apex", SERVERS)
    complete = answer("apex", '"wild" "card"', "unrelated")
    udp = Mock(
        side_effect=[
            answer("apex"),
            answer("wildcard"),
            complete,
            answer("apex"),
            complete,
            complete,
        ]
    )
    monkeypatch.setattr("dns.query.udp", udp)
    check.wait(30)
    assert clock.now == 6
    assert [call.args[1] for call in udp.call_args_list] == [
        "192.0.2.1",
        "192.0.2.1",
        "192.0.2.1",
        "192.0.2.2",
        "192.0.2.1",
        "192.0.2.2",
    ]
    assert [call.args[0] for call in lookup.call_args_list] == [
        "ns1.alidns.com.",
        "ns2.alidns.com.",
    ]


@pytest.mark.parametrize(
    "response",
    [
        answer("apex", authoritative=False),
        answer("apex", alias="other.example.com"),
        answer("APEX"),
        answer("unrelated"),
    ],
)
def test_inconclusive_answer_uses_only_configured_wait(response, clock, lookup, monkeypatch):
    check = PropagationCheck()
    check.add(NAME, "apex", SERVERS)
    udp = Mock(return_value=response)
    monkeypatch.setattr("dns.query.udp", udp)
    check.wait(5)
    assert clock.sleeps == [2, 2, 1]
    assert udp.call_count == 3


def test_transient_dns_errors_can_recover(clock, lookup, monkeypatch):
    check = PropagationCheck()
    check.add(NAME, "apex", SERVERS[:1])
    query = Mock(
        side_effect=[
            dns.resolver.NXDOMAIN(),
            dns.resolver.NoAnswer(),
            dns.exception.Timeout(),
            dns.resolver.Answer(dns.name.from_text(NAME), dns.rdatatype.TXT, 1, answer("apex")),
        ]
    )
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", query)
    check.wait(30)
    assert clock.now == 6
    assert query.call_count == 4


def test_multiple_names_and_dns_lookups_share_one_deadline(clock, lookup, monkeypatch, caplog):
    check = PropagationCheck()
    check.add(NAME, "apex", SERVERS[:1])
    check.add("_acme-challenge.other.example.com", "secret-token", SERVERS[1:])

    def query(name, rdtype, *, lifetime, search):
        assert rdtype == "TXT" and not search
        if name == NAME + ".":
            clock.now += 1.5
            return dns.resolver.Answer(
                dns.name.from_text(NAME), dns.rdatatype.TXT, 1, answer("apex")
            )
        assert lifetime == 0.5
        clock.now += lifetime
        raise OSError("secret-token")

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", Mock(side_effect=query))
    with caplog.at_level(logging.DEBUG):
        check.wait(2)
    assert lookup.call_args.kwargs["lifetime"] == 0.5
    assert clock.now == 2
    assert clock.sleeps == []
    assert "secret-token" not in caplog.text


def test_no_time_left_after_address_lookup(clock, lookup, monkeypatch):
    def slow_lookup(name, **kwargs):
        clock.now += kwargs["lifetime"]
        return SimpleNamespace(addresses=lambda: ["192.0.2.1"])

    lookup.side_effect = slow_lookup
    query = Mock()
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", query)
    check = PropagationCheck()
    check.add(NAME, "apex", SERVERS)
    check.wait(1)
    query.assert_not_called()
    assert clock.now == 1
    assert not clock.sleeps


def test_missing_nameservers_falls_back_once(clock, lookup):
    check = PropagationCheck()
    check.wait(30)
    check.add(NAME, "apex", SERVERS)
    check.wait(0)
    check.add("_acme-challenge.other.example.com", "token", ())
    check.wait(30)
    assert clock.sleeps == [30]
    lookup.assert_not_called()
