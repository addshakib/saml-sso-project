#!/usr/bin/env python3
"""
End-to-end test that behaves like a browser. Run it while the stack is up:

    pip install requests
    python tests/e2e_test.py                 # uses certs/ca/ca.crt, needs the hosts-file entries
    python tests/e2e_test.py --dump          # additionally saves the decoded SAML messages to ./captured/

It checks, in order, every requirement of the assignment and prints PASS/FAIL per check.
"""
import base64
import html
import re
import sys
import urllib.parse
import zlib
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
CA = str(ROOT / "certs/ca/ca.crt")
SP, IDP = "https://sp.example.com", "https://idp.example.com"
results = []


def check(label, ok, extra=""):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f"  -> {extra}" if extra else ""))
    return ok


def form_fields(page):
    action = re.search(r'<form[^>]*action="([^"]+)"', page).group(1)
    fields = dict(re.findall(r'<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"', page))
    return html.unescape(action), {k: html.unescape(v) for k, v in fields.items()}


def main():
    s = requests.Session()
    s.verify = CA
    s.trust_env = False   # ignore proxy / CA-bundle environment variables

    # --- plain HTTP must be redirected to HTTPS (never served)
    for host in ("idp.example.com", "sp.example.com"):
        r = requests.get(f"http://{host}/service1", allow_redirects=False, timeout=10)
        check(f"http://{host} is redirected to HTTPS", r.status_code == 301 and r.headers["Location"].startswith("https://"))

    # --- both services are protected
    for svc in ("service1", "service2"):
        r = requests.get(f"{SP}/{svc}", verify=CA, allow_redirects=False)
        loc = r.headers.get("Location", "")
        check(f"/{svc} without login redirects to the IdP", r.status_code == 302 and loc.startswith(f"{IDP}/sso/redirect"))

    # --- Service A: AuthnRequest
    r = s.get(f"{SP}/service1", allow_redirects=False)
    loc = r.headers["Location"]
    q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    authn_xml = zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15).decode()
    check("AuthnRequest uses HTTP-Redirect and is SIGNED (Signature + SigAlg params)", "Signature" in q and "SigAlg" in q,
          q["SigAlg"][0].split("#")[-1] if "SigAlg" in q else "")
    check("AuthnRequest carries SP entity ID as Issuer", f"<saml:Issuer" in authn_xml.replace("saml2:", "saml:") and SP in authn_xml)

    # --- tampered AuthnRequest must be refused by the IdP
    bad = dict((k, v[0]) for k, v in q.items())
    bad["RelayState"] = bad.get("RelayState", "") + "x"
    r2 = requests.get(f"{IDP}/sso/redirect", params=bad, verify=CA, allow_redirects=False)
    check("IdP rejects a tampered/invalid AuthnRequest signature", r2.status_code == 400)

    # --- unsigned AuthnRequest must be refused
    unsigned = {"SAMLRequest": q["SAMLRequest"][0]}
    r2 = requests.get(f"{IDP}/sso/redirect", params=unsigned, verify=CA, allow_redirects=False)
    check("IdP rejects an UNSIGNED AuthnRequest", r2.status_code == 400)

    # --- login at the IdP
    r = s.get(loc, allow_redirects=True)
    check("IdP shows a login form (no IdP session yet)", "Sign in" in r.text and 'name="password"' in r.text)
    r = s.post(f"{IDP}/login", data={"username": "alice", "password": "wrong"})
    check("Wrong password is refused", "Invalid username or password" in r.text)
    r = s.post(f"{IDP}/login", data={"username": "alice", "password": "alice123"})
    action, fields = form_fields(r.text)
    check("IdP answers with an auto-submit HTTP-POST form to the SP ACS", action == f"{SP}/acs" and "SAMLResponse" in fields, action)

    resp_xml = base64.b64decode(fields["SAMLResponse"]).decode()
    if "--dump" in sys.argv:   # save decoded messages for the report (what SAML-tracer would show)
        out = ROOT / "captured"; out.mkdir(exist_ok=True)
        (out / "1-authnrequest.xml").write_text(authn_xml)
        (out / "1-authnrequest-redirect-url.txt").write_text(loc)
        (out / "2-response-as-seen-in-browser.xml").write_text(resp_xml)
        print(f"      decoded messages written to {out}")
    check("Response is signed", "<ds:Signature" in resp_xml.split("<saml:EncryptedAssertion")[0] or "SignatureValue" in resp_xml.split("EncryptedAssertion")[0])
    check("Assertion travels ENCRYPTED (EncryptedAssertion/CipherValue present)", "EncryptedAssertion" in resp_xml and "CipherValue" in resp_xml)
    check("No plaintext attributes/NameID visible in the browser-side message",
          "alice@example.com" not in resp_xml and "AttributeStatement" not in resp_xml)

    # --- deliver to ACS -> redirected to Service A
    r = s.post(action, data=fields, allow_redirects=False)
    check("SP accepts the Response (verifies signature, issuer, audience, validity)", r.status_code == 302, r.headers.get("Location", r.text[:200]))
    r = s.get(r.headers["Location"])
    check("Service A displays identity + attributes",
          r.status_code == 200 and "alice@example.com" in r.text and "Alice Rahman" in r.text and "Service A" in r.text)

    # --- Service B: SSO, no more logins
    r = s.get(f"{SP}/service2", allow_redirects=False)
    check("Service B opens immediately (HTTP 200, NO redirect to IdP, NO new login)", r.status_code == 200 and "Service B" in r.text and "alice@example.com" in r.text)

    # --- replay of the very same Response must fail
    s2 = requests.Session(); s2.verify = CA; s2.trust_env = False
    r = s2.post(action, data=fields, allow_redirects=False)
    check("Replaying the captured SAMLResponse is rejected", r.status_code == 403, r.text[:0])

    # --- IdP-side SSO: clear only the SP session, IdP still knows the user
    s.get(f"{SP}/logout/local")
    r = s.get(f"{SP}/service2", allow_redirects=False)
    r = s.get(r.headers["Location"], allow_redirects=False)         # -> IdP /sso/redirect
    r = s.get(IDP + r.headers["Location"], allow_redirects=True) if r.headers.get("Location", "").startswith("/") else r
    action, fields = form_fields(r.text) if "SAMLResponse" in r.text else (None, None)
    check("After clearing only the SP session the IdP re-issues a Response WITHOUT a password prompt", bool(fields))
    if fields:
        r = s.post(action, data=fields, allow_redirects=True)
        check("...and Service B is reachable again", "Service B" in r.text and "alice@example.com" in r.text)

    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
