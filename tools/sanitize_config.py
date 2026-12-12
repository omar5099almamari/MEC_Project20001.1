#!/usr/bin/env python3
"""Remove secrets from a pfSense config.xml backup before publishing it.
Usage: python3 sanitize_config.py config-codeline-fw.xml config-sanitized.xml"""
import re, sys
SECRET_TAGS = ["password", "bcrypt-hash", "sha512-hash", "prv", "tls", "shared_key",
               "authorizedkeys", "ipsecpsk", "pre-shared-key", "community", "radius_secret",
               "ldap_bindpw", "api_key", "secret"]
src, dst = sys.argv[1], sys.argv[2]
xml = open(src, encoding="utf-8").read()
n = 0
for t in SECRET_TAGS:
    xml, k = re.subn(rf"<{t}>.*?</{t}>", f"<{t}>REMOVED</{t}>", xml, flags=re.S)
    n += k
open(dst, "w", encoding="utf-8").write(xml)
print(f"{n} secret values removed -> {dst}")
