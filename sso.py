"""Optional single sign-on through a reverse proxy (Authelia, Authentik, oauth2-proxy, Caddy/Traefik/nginx
with forward auth): the proxy logs the user in (with its own second factor) and passes the user name in a
header. slimkvm believes that header only from the proxy's own addresses (trusted_proxies), never from
anybody else in the network. The proxy must remove such headers coming from clients (they all do).

[sso]
header = Remote-User                 user name set by the proxy
groups_header = Remote-Groups        comma separated groups (only with allowed_groups)
allowed_groups =                     only these groups may use slimkvm (empty: any user the proxy lets in)
trusted_proxies = 127.0.0.1 ::1      addresses/networks of the proxy
forwarded_for = yes                  client address for lockout, limits and logs from X-Forwarded-For
local_login = yes                    keep slimkvm's own login as a fallback (no: only through the proxy)
logout_url =                         where "Log out" leads (the proxy's logout)
"""

import ipaddress
import re

USER = re.compile(r"^[A-Za-z0-9._@+-]{1,64}$")
HOST = re.compile(r"^[A-Za-z0-9.-]+(:[0-9]{1,5})?$|^\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?$")


def addr(ip):
    """An address as ipaddress object (zone index dropped, IPv4-mapped IPv6 as IPv4), or None."""
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return None
    return a.ipv4_mapped or a if a.version == 6 else a


def yes(value):
    return str(value).strip().lower() in ("yes", "true", "1", "on")


class SSO:
    def __init__(self, section):
        get = section.get
        self.header = get("header", "Remote-User")
        self.groups_header = get("groups_header", "Remote-Groups")
        self.allowed = {g for g in get("allowed_groups", "").replace(",", " ").split() if g}
        self.proxies = [ipaddress.ip_network(p, strict=False) for p in get("trusted_proxies", "127.0.0.1 ::1").split()]
        self.forwarded_for = yes(get("forwarded_for", "yes"))
        self.local_login = yes(get("local_login", "yes"))
        self.logout_url = get("logout_url", "")

    def trusted(self, peer):
        a = addr(peer)
        return a is not None and any(a in n for n in self.proxies)

    def client_ip(self, peer, headers):
        """The real client: the last X-Forwarded-For entry, which our trusted proxy appended."""
        if self.forwarded_for and self.trusted(peer):
            last = (headers.get("X-Forwarded-For") or "").split(",")[-1].strip()
            if addr(last) is not None:
                return last
        return peer

    def public_host(self, peer, headers):
        """The host name the browser used. From a trusted proxy X-Forwarded-Host: proxies like Caddy set Host
        to the upstream (127.0.0.1:8443) when they talk HTTPS to slimkvm. Otherwise the Host header."""
        if self.trusted(peer):
            fwd = (headers.get("X-Forwarded-Host") or "").split(",")[-1].strip()
            if HOST.match(fwd):
                return fwd
        return headers.get("Host")

    def user(self, peer, headers):
        """(name, allowed): name from the proxy's header, or (None, False). Not from a trusted proxy: ignored."""
        if not self.trusted(peer):
            return None, False
        name = (headers.get(self.header) or "").strip()
        if not USER.match(name):
            return None, False
        if self.allowed:
            groups = {g.strip() for g in (headers.get(self.groups_header) or "").split(",") if g.strip()}
            return name, bool(groups & self.allowed)
        return name, True
