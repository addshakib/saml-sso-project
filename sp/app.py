"""
Service Provider  -  entity ID https://sp.example.com
Library: python3-saml (OneLogin)  +  Flask

Two federated, protected services:
    https://sp.example.com/service1   (Service A)
    https://sp.example.com/service2   (Service B)

Flow: no SP session -> signed AuthnRequest (HTTP-Redirect) -> IdP -> Response (HTTP-POST) to /acs
      -> signature/issuer/audience/validity/encryption checks -> SP session -> service page.
With an SP session, Service B is served immediately: that is the SSO step.
"""
import logging
import os
import time
import uuid
from html import escape

from flask import Flask, abort, make_response, redirect, render_template_string, request, session
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser
from werkzeug.middleware.proxy_fix import ProxyFix

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s SP  %(levelname)s %(message)s")
log = logging.getLogger("sp")

BASE = os.environ.get("SP_BASE_URL", "https://sp.example.com")
HOST = BASE.split("://", 1)[1]
ENTITY_ID = os.environ.get("SP_ENTITY_ID", BASE)
KEY_FILE = os.environ.get("SAML_KEY_FILE", "/run/keys/saml.key")
CERT_FILE = os.environ.get("SAML_CERT_FILE", "/run/keys/saml.crt")
IDP_METADATA = os.environ.get("IDP_METADATA_FILE", "/run/metadata/idp-metadata.xml")  # <- IMPORTED trust anchor
OWN_METADATA = os.environ.get("OWN_METADATA_FILE", "/run/metadata/sp-metadata.xml")


def build_settings():
    # ---- IMPORT the IdP metadata: entity ID, SSO endpoint and signing certificate come from this file only.
    with open(IDP_METADATA, "r", encoding="utf-8") as fh:
        idp = OneLogin_Saml2_IdPMetadataParser.parse(fh.read())["idp"]
    with open(CERT_FILE) as c, open(KEY_FILE) as k:
        cert, key = c.read(), k.read()
    return {
        "strict": True,     # enforce Destination, Audience, validity window, InResponseTo, signatures ...
        "debug": False,
        "sp": {
            "entityId": ENTITY_ID,
            "assertionConsumerService": {"url": f"{BASE}/acs",
                                         "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"},
            "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            "x509cert": cert,       # SAML signing+encryption certificate (NOT the TLS certificate)
            "privateKey": key,      # signs AuthnRequests, decrypts assertions
        },
        "idp": idp,
        "security": {
            "authnRequestsSigned": True,        # BONUS (i): signed AuthnRequest
            "wantMessagesSigned": True,         # the <Response> must be signed
            "wantAssertionsSigned": True,       # the <Assertion> must be signed
            "wantAssertionsEncrypted": True,    # BONUS (i): the <Assertion> must arrive encrypted
            "wantNameId": True,
            "wantNameIdEncrypted": False,
            "requestedAuthnContext": False,
            "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
            "rejectDeprecatedAlgorithm": True,  # refuse SHA-1 based signatures
            "allowRepeatAttributeName": True,
        },
    }


SETTINGS = build_settings()
log.info("SP ready. entityID=%s  trusted IdP=%s", ENTITY_ID, SETTINGS["idp"]["entityId"])

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = os.environ.get("FLASK_SECRET", "dev-only-change-me-sp")
# SameSite=None;Secure so the session cookie also accompanies the cross-site POST from the IdP to /acs.
app.config.update(SESSION_COOKIE_NAME="sp_session", SESSION_COOKIE_SECURE=True,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="None")

SEEN_ASSERTIONS = {}   # assertion ID -> expiry   (replay protection)
LAST_XML = {}          # session id -> decrypted response XML (shown for inspection only)

SERVICES = {"service1": "Service A", "service2": "Service B"}


def saml_request_data():
    return {"https": "on", "http_host": HOST, "script_name": request.path,
            "get_data": request.args.copy(), "post_data": request.form.copy()}


def safe_target(url):
    return url if url and url.startswith(BASE + "/") else BASE + "/"


# --------------------------------------------------------------------------- pages
CSS = """body{font-family:system-ui,Segoe UI,Arial;margin:0;background:#f1f5f9;color:#0f172a}
header{background:#0f172a;color:#fff;padding:14px 28px;display:flex;justify-content:space-between;align-items:center}
header a{color:#a5b4fc;text-decoration:none;margin-left:16px;font-size:14px}
main{max-width:860px;margin:26px auto;padding:0 20px}
.card{background:#fff;border-radius:12px;padding:22px 26px;margin-bottom:18px;box-shadow:0 1px 4px #0001}
h1{margin:0 0 6px} h2{font-size:16px;margin:0 0 12px;color:#334155}
table{border-collapse:collapse;width:100%} td,th{text-align:left;padding:7px 10px;border-bottom:1px solid #e2e8f0;font-size:14px}
th{width:34%;color:#475569;font-weight:600} .tag{display:inline-block;background:#dcfce7;color:#166534;border-radius:20px;padding:2px 10px;font-size:12px;margin:2px 4px 2px 0}
.badge{background:#6366f1;color:#fff;border-radius:6px;padding:2px 9px;font-size:12px} pre{background:#0f172a;color:#cbd5e1;padding:14px;border-radius:8px;overflow:auto;font-size:12px}
.btn{display:inline-block;background:#6366f1;color:#fff;padding:9px 16px;border-radius:8px;text-decoration:none;font-size:14px;margin-right:8px}
.btn.alt{background:#e2e8f0;color:#0f172a} .err{background:#fee2e2;color:#7f1d1d}"""

LAYOUT = """<!doctype html><html><head><meta charset="utf-8"><title>SP - {{ title }}</title><style>""" + CSS + """</style></head><body>
<header><div><b>Service Provider</b> &middot; {{ eid }}</div>
<div>{% if user %}signed in as <b>{{ user }}</b>
 <a href="/">Home</a><a href="/service1">Service A</a><a href="/service2">Service B</a>
 <a href="/logout/local">Clear SP session only</a><a href="/logout">Logout (SP + IdP)</a>{% endif %}</div></header>
<main>{{ body|safe }}</main></body></html>"""


def page(title, body):
    return render_template_string(LAYOUT, title=title, body=body, eid=ENTITY_ID, user=session.get("nameid"))


@app.get("/")
def home():
    if session.get("nameid"):
        body = ("<div class='card'><h1>Welcome</h1><p>You have an SP session. Open either service &ndash; no second login is needed.</p>"
                "<a class='btn' href='/service1'>Open Service A</a><a class='btn' href='/service2'>Open Service B</a></div>")
    else:
        body = ("<div class='card'><h1>Federated SSO demo</h1><p>Two services are protected. Opening either one starts SAML SSO via the IdP.</p>"
                "<a class='btn' href='/service1'>Open Service A</a><a class='btn' href='/service2'>Open Service B</a>"
                "<a class='btn alt' href='/metadata'>SP metadata</a></div>")
    return page("Home", body)


@app.get("/metadata")
def metadata():
    with open(OWN_METADATA, "rb") as fh:
        resp = make_response(fh.read())
    resp.headers["Content-Type"] = "application/samlmetadata+xml"
    return resp


@app.get("/healthz")
def healthz():
    return "ok"


SERVICE_BODY = """
<div class="card"><h1>{{ name }} <span class="badge">protected</span></h1>
<p>You reached <b>{{ path }}</b> as an authenticated, federated user.</p>
<p>{% if other == 'service2' %}<a class="btn" href="/service2">Go to Service B</a>{% else %}<a class="btn" href="/service1">Go to Service A</a>{% endif %}</p></div>
<div class="card"><h2>Authenticated identity (released by the IdP)</h2><table>
<tr><th>NameID (email)</th><td>{{ s.nameid }}</td></tr>
<tr><th>NameID format</th><td>{{ s.nameid_format }}</td></tr>
{% for k, v in s.attrs.items() %}<tr><th>Attribute: {{ k }}</th><td>{{ v|join(', ') }}</td></tr>{% endfor %}
<tr><th>Issuer (IdP)</th><td>{{ s.issuer }}</td></tr>
<tr><th>SP session established</th><td>{{ s.login_time }} (SAML login performed once)</td></tr></table></div>
<div class="card"><h2>What the SP verified before granting access</h2>
<span class="tag">Response signature</span><span class="tag">Assertion signature</span><span class="tag">Assertion was encrypted &amp; decrypted</span>
<span class="tag">Issuer = IdP entity ID</span><span class="tag">Audience = SP entity ID</span><span class="tag">Valid time window</span>
<span class="tag">InResponseTo matches AuthnRequest</span><span class="tag">Destination = ACS URL</span><span class="tag">No replay</span>
<table style="margin-top:10px">
<tr><th>Audience restriction</th><td>{{ s.audience }}</td></tr>
<tr><th>Assertion valid until</th><td>{{ s.not_on_or_after }}</td></tr>
<tr><th>Assertion ID</th><td>{{ s.assertion_id }}</td></tr>
<tr><th>InResponseTo (AuthnRequest ID)</th><td>{{ s.in_response_to }}</td></tr>
<tr><th>Authn context</th><td>{{ s.authn_context }}</td></tr></table></div>
<div class="card"><details><summary><b>Decrypted &lt;Response&gt; as seen by the SP only</b> (in the browser it was ciphertext)</summary>
<pre>{{ xml }}</pre></details></div>"""


def require_login(service):
    if session.get("nameid"):
        return None
    # --- not authenticated: build a SIGNED AuthnRequest and redirect the browser to the IdP (HTTP-Redirect binding)
    auth = OneLogin_Saml2_Auth(saml_request_data(), SETTINGS)
    target = f"{BASE}/{service}"
    url = auth.login(return_to=target)
    session["authn_request_id"] = auth.get_last_request_id()
    log.info("No session for /%s -> AuthnRequest %s sent to IdP (signed, HTTP-Redirect)", service, auth.get_last_request_id())
    return redirect(url)


def service_view(service):
    r = require_login(service)
    if r:
        return r
    ctx = {k: session.get(k) for k in ("nameid", "nameid_format", "attrs", "issuer", "login_time", "audience",
                                       "not_on_or_after", "assertion_id", "in_response_to", "authn_context")}
    xml = LAST_XML.get(session.get("sid"), "(not available)")
    other = "service2" if service == "service1" else "service1"
    log.info("/%s served to %s from the existing SP session (no login)", service, session["nameid"])
    body = render_template_string(SERVICE_BODY, name=SERVICES[service], path=f"/{service}", other=other, s=ctx, xml=xml)
    return page(SERVICES[service], body)


@app.get("/service1")
def service1():
    return service_view("service1")


@app.get("/service2")
def service2():
    return service_view("service2")


@app.post("/acs")
def acs():
    auth = OneLogin_Saml2_Auth(saml_request_data(), SETTINGS)
    auth.process_response(request_id=session.pop("authn_request_id", None))
    errors = auth.get_errors()
    if errors or not auth.is_authenticated():
        reason = auth.get_last_error_reason() or ", ".join(errors) or "not authenticated"
        log.warning("REJECTED SAML Response: %s | %s", errors, reason)
        body = (f"<div class='card err'><h1>Access denied</h1><p>The SAML Response was rejected.</p>"
                f"<p><b>{escape(', '.join(errors) or 'error')}</b></p><p>{escape(str(reason))}</p></div>")
        return page("Denied", body), 403

    aid, exp = auth.get_last_assertion_id(), auth.get_last_assertion_not_on_or_after()
    now = time.time()
    for k in [k for k, v in SEEN_ASSERTIONS.items() if v < now]:
        SEEN_ASSERTIONS.pop(k, None)
    if aid in SEEN_ASSERTIONS:
        log.warning("REJECTED replayed assertion %s", aid)
        return page("Denied", "<div class='card err'><h1>Access denied</h1><p>Assertion replay detected.</p></div>"), 403
    SEEN_ASSERTIONS[aid] = exp or now + 300

    attrs = auth.get_friendlyname_attributes() or auth.get_attributes()
    sid = uuid.uuid4().hex
    LAST_XML[sid] = auth.get_last_response_xml(pretty_print_if_possible=True)
    session.update(
        sid=sid, nameid=auth.get_nameid(), nameid_format=auth.get_nameid_format(), attrs=attrs,
        issuer=SETTINGS["idp"]["entityId"], login_time=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        audience=ENTITY_ID, not_on_or_after=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(exp)) if exp else "-",
        assertion_id=aid, in_response_to=auth.get_last_response_in_response_to(),
        authn_context=", ".join(auth.get_last_authn_contexts() or []) or "-",
    )
    log.info("SAML Response ACCEPTED for %s (assertion %s): signature, issuer, audience, validity, encryption OK",
             auth.get_nameid(), aid)
    return redirect(safe_target(request.form.get("RelayState")))


@app.get("/logout/local")
def logout_local():
    LAST_XML.pop(session.get("sid"), None)
    session.clear()
    return page("SP session cleared",
                "<div class='card'><h1>SP session cleared</h1><p>The IdP session is still alive. Open a service again: the IdP will answer "
                "<b>without asking for a password</b>.</p><a class='btn' href='/service1'>Open Service A</a><a class='btn' href='/service2'>Open Service B</a></div>")


@app.get("/logout")
def logout():
    LAST_XML.pop(session.get("sid"), None)
    session.clear()
    return redirect("https://idp.example.com/logout?return=" + BASE + "/")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
