#!/usr/bin/env python3
# Usage: http_request.py <method> <url> <timeout>
# Environment: DNS_HTTP_HEADERS (one per line), DNS_HTTP_DATA, DNS_CA_FILE
# Prints the response body. Exit code: 0 ok, 22 HTTP error, 1 connection/TLS error.
import os, ssl, sys, urllib.error, urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args): # never forward credentials to another host
        return None

method, url, timeout = sys.argv[1], sys.argv[2], int(sys.argv[3])
headers = dict(h.split(": ", 1) for h in os.environ.get("DNS_HTTP_HEADERS", "").splitlines() if ": " in h)
data = os.environ.get("DNS_HTTP_DATA", "").encode("utf8") or None
context = ssl.create_default_context(cafile=os.environ["DNS_CA_FILE"])
opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=context))
try:
    with opener.open(urllib.request.Request(url, data=data, headers=headers, method=method), timeout=timeout) as resp:
        print(resp.read().decode("utf8", "replace"))
except urllib.error.HTTPError as e:
    print(e.read().decode("utf8", "replace"))
    sys.exit(22)
except OSError as e:
    sys.stderr.write("{0} request failed: {1}\n".format(method, e))
    sys.exit(1)
