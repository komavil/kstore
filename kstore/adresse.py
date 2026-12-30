# SPDX-License-Identifier: AGPL-3.0-or-later
"""Adresses et réseaux IP saisis ou reçus. `ipaddress` accepte n'importe quel texte après « % » (zone IPv6), retours à la ligne
compris : une « adresse » recopiée dans smb.conf ou rsyslog y ajoutait ses propres directives. Zone limitée ici à un nom d'interface."""
import ipaddress
import re

_FORME = re.compile(r'[0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.-]{1,15})?(?:/[0-9A-Fa-f:.]+)?')


def _sur(v):
    if isinstance(v, str) and not _FORME.fullmatch(v):
        raise ValueError(f'adresse IP invalide : {v[:60]!r}')
    return v


def ip_address(v):
    return ipaddress.ip_address(_sur(v))


def ip_interface(v):
    return ipaddress.ip_interface(_sur(v))


def ip_network(v, strict=True):
    return ipaddress.ip_network(_sur(v), strict=strict)


def ipv6_address(v):
    return ipaddress.IPv6Address(_sur(v))
