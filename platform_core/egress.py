"""Exact-destination outbound transport with DNS validation and IP pinning.

Operator configuration only. This is an application boundary; host firewalls are
still required to constrain third-party libraries and a compromised worker.
"""
import asyncio
import ipaddress
import socket
import ssl

import httpx


class EgressDenied(httpx.TransportError):
    pass


def networks(values):
    if not isinstance(values, (tuple, list)) or len(values) > 32:
        raise ValueError('bounded explicit egress networks required')
    try:
        return tuple(ipaddress.ip_network(value, strict=True) for value in values)
    except (TypeError, ValueError):
        raise ValueError('canonical egress CIDRs required') from None


async def _resolve(host, port):
    records = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return tuple(dict.fromkeys(record[4][0] for record in records))


class EgressTransport(httpx.AsyncBaseTransport):
    def __init__(self, destination, *, allowed_networks=(), allow_loopback_http=False,
                 resolver=None, inner=None, ssl_context=None, exact_query=False):
        url = httpx.URL(destination)
        if (url.scheme not in ('https', 'http') or not url.host or url.userinfo or (url.query and exact_query is not True) or url.fragment
                or url.scheme == 'http' and not allow_loopback_http):
            raise ValueError('fixed HTTPS egress destination required')
        if url.scheme == 'http':
            try:
                if not ipaddress.ip_address(url.host).is_loopback: raise ValueError()
            except ValueError:
                raise ValueError('HTTP requires a literal loopback destination') from None
        if ssl_context is not None and (not isinstance(ssl_context,ssl.SSLContext)
                or ssl_context.verify_mode!=ssl.CERT_REQUIRED or not ssl_context.check_hostname
                or ssl_context.minimum_version<ssl.TLSVersion.TLSv1_2):
            raise ValueError('verified TLS 1.2+ context required')
        if ssl_context is None:
            ssl_context=ssl.create_default_context()
            ssl_context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.destination = url
        self.allowed_networks = networks(allowed_networks)
        self.loopback = allow_loopback_http and url.scheme == 'http'
        self.resolve = resolver or _resolve
        self.inner = inner or httpx.AsyncHTTPTransport(retries=0, trust_env=False,verify=ssl_context or True)

    def _allowed(self, value):
        ip = ipaddress.ip_address(value)
        if (ip.is_link_local or ip.is_multicast or ip.is_unspecified or '%' in value
                or isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped or ip.sixtofour or ip.teredo)):
            return False
        if self.loopback: return ip.is_loopback
        if self.allowed_networks:
            return any(ip in network for network in self.allowed_networks)
        return ip.is_global

    async def handle_async_request(self, request):
        if request.url != self.destination:
            raise EgressDenied('outbound destination rejected')
        try:
            try:
                ipaddress.ip_address(request.url.host)
                addresses = (request.url.host,)
            except ValueError:
                async with asyncio.timeout(5):
                    addresses = await self.resolve(request.url.host, request.url.port or 443)
            if (not isinstance(addresses, (list, tuple)) or not 1 <= len(addresses) <= 32
                    or not all(self._allowed(value) for value in addresses)):
                raise ValueError()
            address = addresses[0]
        except (OSError, ValueError, TypeError, TimeoutError):
            raise EgressDenied('outbound address rejected') from None
        # Connect to the validated literal, keeping original Host and TLS identity.
        # No second hostname resolution can redirect the connection to a private IP.
        headers = request.headers.copy()
        headers['Host'] = self.destination.netloc.decode('ascii')
        pinned = httpx.Request(request.method, request.url.copy_with(host=address), headers=headers,
            stream=request.stream, extensions={**request.extensions, 'sni_hostname': self.destination.host})
        return await self.inner.handle_async_request(pinned)

    async def aclose(self):
        await self.inner.aclose()
