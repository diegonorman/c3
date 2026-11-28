"""
Domain Fronting — tunnel HTTPS through CDN front domains.
Uses Cloudflare, CloudFront, or generic CDN where SNI ≠ Host header.
"""
import asyncio
import ssl
import urllib.parse
from typing import Dict, Optional, Tuple, List

import aiohttp


class DomainFronting:
    """Configures aiohttp client for domain fronting."""

    def __init__(
        self,
        front_domain: str,
        origin_host: str,
        cdn_type: str = "cloudflare",
    ):
        """
        Args:
            front_domain: The CDN-facing domain (in SNI/TLS)
            origin_host: The actual origin host (in Host header)
            cdn_type: One of "cloudflare", "cloudfront", "generic"
        """
        self.front_domain = front_domain
        self.origin_host = origin_host
        self.cdn_type = cdn_type.lower()
        self._connector: Optional[aiohttp.TCPConnector] = None

    def _get_ssl_context(self):
        """Build SSL context that connects to front_domain SNI."""
        ctx = ssl.create_default_context()
        return ctx

    def _get_connector(self) -> aiohttp.TCPConnector:
        if self._connector is None or self._connector.closed:
            self._connector = aiohttp.TCPConnector(
                ssl=self._get_ssl_context(),
                ttl_dns_cache=300,
                force_close=False,
                enable_cleanup_closed=True,
            )
        return self._connector

    def prepare_request(
        self, url: str, headers: Dict[str, str]
    ) -> Tuple[str, Dict[str, str]]:
        """
        Adjust URL and headers for domain fronting.
        Returns (modified_url, modified_headers).
        """
        headers = dict(headers)
        headers["Host"] = self.origin_host

        parsed = urllib.parse.urlparse(url)
        new_netloc = self.front_domain
        if parsed.port:
            new_netloc = f"{self.front_domain}:{parsed.port}"
        fronted_url = urllib.parse.urlunparse((
            parsed.scheme, new_netloc, parsed.path,
            parsed.params, parsed.query, parsed.fragment
        ))

        return fronted_url, headers

    def get_session(self) -> aiohttp.ClientSession:
        """Get a ClientSession configured for domain fronting."""
        connector = self._get_connector()
        return aiohttp.ClientSession(connector=connector)

    async def close(self):
        if self._connector and not self._connector.closed:
            await self._connector.close()
        self._connector = None


class CloudflareFronting(DomainFronting):
    """Legacy wrapper for Cloudflare domain fronting."""

    def __init__(self, real_host: str, real_port: int = 443, worker_path: str = "/proxy", front_domain: str = "cdn.cloudflare.com"):
        super().__init__(front_domain=front_domain, origin_host=real_host, cdn_type="cloudflare")

    @property
    def sni(self) -> str:
        return self.front_domain

    @property
    def host_header(self) -> str:
        return self.origin_host


class CloudFrontFronting(DomainFronting):
    """Legacy wrapper for CloudFront domain fronting."""

    def __init__(self, real_host: str, real_port: int = 443, distribution_domain: str = "d111111abcdef8.cloudfront.net"):
        super().__init__(front_domain=distribution_domain, origin_host=real_host, cdn_type="cloudfront")

    @property
    def sni(self) -> str:
        return self.front_domain

    @property
    def host_header(self) -> str:
        return self.origin_host


def create_fronting(provider: str = "cloudflare", **kwargs) -> Optional[DomainFronting]:
    """Legacy factory function."""
    if provider == "cloudflare":
        return CloudflareFronting(**kwargs)
    elif provider == "cloudfront":
        return CloudFrontFronting(**kwargs)
    return None


class FrontingManager:
    """Manages multiple fronting configurations and automatic failover."""

    def __init__(self):
        self.fronts: Dict[str, DomainFronting] = {}
        self._current: Optional[str] = None
        self._session: Optional[aiohttp.ClientSession] = None

    def register(self, name: str, front_domain: str, origin_host: str, cdn_type: str = "cloudflare"):
        self.fronts[name] = DomainFronting(front_domain, origin_host, cdn_type)
        return self

    async def health_check_all(self) -> Dict[str, bool]:
        results = {}
        for name, front in self.fronts.items():
            try:
                session = front.get_session()
                async with session.get(f"https://{front.front_domain}/health", timeout=aiohttp.ClientTimeout(total=5)) as resp:
                    results[name] = resp.status < 500
                await session.close()
            except Exception:
                results[name] = False
        return results

    def get(self, name: str) -> Optional[DomainFronting]:
        return self.fronts.get(name)

    def get_first_healthy(self, health: Dict[str, bool] = None) -> Optional[DomainFronting]:
        if health is None:
            import asyncio
            health = asyncio.run(self.health_check_all())
        for name, front in self.fronts.items():
            if health.get(name, False):
                return front
        return None