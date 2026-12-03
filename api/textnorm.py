"""Vietnamese text helpers: diacritic folding, defanging."""
from __future__ import annotations

import re
import unicodedata


def fold(s: str) -> str:
    """Lowercase + strip Vietnamese diacritics ("Giao Hàng Nhanh" -> "giao hang nhanh")."""
    s = s.lower().replace("đ", "d").replace("Đ", "d")
    s = unicodedata.normalize("NFKD", s)
    return "".join(c for c in s if not unicodedata.combining(c))


def defang(url: str) -> str:
    """Make a URL non-clickable: https://a.b/c -> hxxps://a[.]b/c."""
    u = re.sub(r"^http", "hxxp", url, flags=re.I)
    m = re.match(r"^(hxxps?://)?([^/]+)(.*)$", u)
    if not m:
        return u.replace(".", "[.]")
    scheme, host, rest = m.group(1) or "", m.group(2), m.group(3)
    return scheme + host.replace(".", "[.]") + rest
