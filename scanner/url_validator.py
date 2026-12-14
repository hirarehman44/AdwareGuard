import ipaddress, socket
from urllib.parse import urlparse
def normalize(u):
    u = u.strip()
    return u if u.lower().startswith(("http://", "https://")) else "https://" + u
def is_safe(url, allow_local=False):
    """SSRF guard: only public http(s) hosts. allow_local is used ONLY for the built-in demo pages."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname: return False, "Enter a valid http or https address."
    if allow_local: return True, ""
    try: infos = socket.getaddrinfo(p.hostname, None)
    except OSError: return False, "The host name could not be resolved."
    for i in infos:
        ip = ipaddress.ip_address(i[4][0].split("%")[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified or not ip.is_global:
            return False, f"Blocked: {ip} is a private/internal address (SSRF protection)."
    return True, ""
