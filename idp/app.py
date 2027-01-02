"""
Identity Provider  -  entity ID https://idp.example.com
Library: pysaml2 (SAML engine)  +  Flask (login page / HTTP glue)

What it does
  * Publishes SSO endpoints for the HTTP-Redirect and HTTP-POST bindings.
  * Verifies the SP's signed AuthnRequest against the certificate found in the SP metadata.
  * Authenticates a user (username + password, hashes in users.json) and keeps an IdP session.
  * Issues a SAML Response:  assertion signed -> assertion encrypted (with the SP's encryption
    certificate taken from the SP metadata) -> whole Response signed.  Sent via HTTP-POST.
"""
import json
import logging
import os
import secrets
import time
from html import escape

from flask import Flask, abort, make_response, redirect, render_template_string, request, session
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

import saml_patches
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.authn_context import PASSWORD
from saml2.config import Config as Saml2Config
from saml2.saml import NAMEID_FORMAT_EMAILADDRESS, NameID
from saml2.server import Server
from saml2.xmldsig import DIGEST_SHA256, SIG_RSA_SHA256

saml_patches.apply()
logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s IdP %(levelname)s %(message)s")
log = logging.getLogger("idp")

BASE = os.environ.get("IDP_BASE_URL", "https://idp.example.com")
ENTITY_ID = os.environ.get("IDP_ENTITY_ID", BASE)
KEY_FILE = os.environ.get("SAML_KEY_FILE", "/run/keys/saml.key")
CERT_FILE = os.environ.get("SAML_CERT_FILE", "/run/keys/saml.crt")
SP_METADATA = os.environ.get("SP_METADATA_FILE", "/run/metadata/sp-metadata.xml")  # <- IMPORTED trust anchor
OWN_METADATA = os.environ.get("OWN_METADATA_FILE", "/run/metadata/idp-metadata.xml")
USERS_FILE = os.environ.get("USERS_FILE", os.path.join(os.path.dirname(__file__), "users.json"))
XMLSEC = os.environ.get("XMLSEC_BINARY", "/usr/bin/xmlsec1")

with open(USERS_FILE) as fh:
    USERS = json.load(fh)

# ---------------------------------------------------------------------------- SAML engine
saml_config = Saml2Config()
saml_config.load(
    {
        "entityid": ENTITY_ID,
        "xmlsec_binary": XMLSEC,
        "key_file": KEY_FILE,
        "cert_file": CERT_FILE,
        "signing_algorithm": SIG_RSA_SHA256,
        "digest_algorithm": DIGEST_SHA256,
        # Trust is configured ONLY through the imported SP metadata (entity ID, ACS URL, SP certificate).
        "metadata": {"local": [SP_METADATA]},
        "service": {
            "idp": {
                "endpoints": {
                    "single_sign_on_service": [
                        (f"{BASE}/sso/redirect", BINDING_HTTP_REDIRECT),
                        (f"{BASE}/sso/post", BINDING_HTTP_POST),
                    ],
                },
                "name_id_format": [NAMEID_FORMAT_EMAILADDRESS],
                "want_authn_requests_signed": True,   # reject unsigned AuthnRequests
                "sign_response": True,                # sign the <Response>
                "sign_assertion": True,               # sign the <Assertion>
                "encrypt_assertion": True,            # encrypt it with the SP's key from SP metadata
                # False = the encrypted assertion keeps the Response's namespace prefixes, so the XML
                # signature digest still matches after the SP decrypts it (self-contained mode renames prefixes).
                "encrypt_assertion_self_contained": False,
                "policy": {"default": {"lifetime": {"minutes": 5}, "attribute_restrictions": None}},
            }
        },
    }
)
saml_config.setattr("idp", "name_form", "urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
idp = Server(config=saml_config)
log.info("IdP ready. entityID=%s  trusted SPs=%s", ENTITY_ID, list(idp.metadata.keys()))

# ---------------------------------------------------------------------------- web app
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = os.environ.get("FLASK_SECRET", "dev-only-change-me-idp")
app.config.update(SESSION_COOKIE_NAME="idp_session", SESSION_COOKIE_SECURE=True,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

PENDING = {}  # token -> validated AuthnRequest (kept server-side; the cookie only holds the token)

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>IdP - {{ title }}</title>
<style>
 body{font-family:system-ui,Segoe UI,Arial;background:#0f172a;color:#e2e8f0;margin:0;display:grid;place-items:center;min-height:100vh}
 .card{background:#1e293b;border-radius:14px;padding:32px 36px;width:380px;box-shadow:0 10px 30px #0006}
 h1{font-size:20px;margin:0 0 4px} .sub{color:#94a3b8;font-size:13px;margin-bottom:18px}
 label{display:block;font-size:13px;margin:12px 0 4px;color:#cbd5e1}
 input{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#e2e8f0}
 button{margin-top:18px;width:100%;padding:11px;border:0;border-radius:8px;background:#6366f1;color:#fff;font-weight:600;cursor:pointer}
 .err{background:#7f1d1d;color:#fecaca;padding:8px 10px;border-radius:8px;font-size:13px;margin-top:10px}
 .ok{color:#86efac} small{color:#94a3b8}
</style></head><body><div class="card">{{ body|safe }}</div></body></html>"""


def render(title, body):
    return render_template_string(PAGE, title=title, body=body)


@app.get("/")
def index():
    user = session.get("user")
    state = f'<p class="ok">You have an IdP session as <b>{escape(user)}</b>.</p><p><a style="color:#a5b4fc" href="/logout">Log out of IdP</a></p>' if user \
        else "<p>No IdP session.</p>"
    return render("Home", f"<h1>Identity Provider</h1><div class='sub'>{escape(ENTITY_ID)}</div>{state}"
                          "<p><small>Metadata: <a style='color:#a5b4fc' href='/metadata'>/metadata</a></small></p>")


@app.get("/metadata")
def metadata():
    with open(OWN_METADATA, "rb") as fh:
        resp = make_response(fh.read())
    resp.headers["Content-Type"] = "application/samlmetadata+xml"
    return resp


@app.get("/healthz")
def healthz():
    return "ok"


def _accept_request(binding):
    """Parse + verify an AuthnRequest and park it until the user is authenticated."""
    if binding == BINDING_HTTP_REDIRECT:
        data = request.args
        saml_req, relay = data.get("SAMLRequest"), data.get("RelayState")
        sigalg, signature = data.get("SigAlg"), data.get("Signature")
    else:
        data = request.form
        saml_req, relay, sigalg, signature = data.get("SAMLRequest"), data.get("RelayState"), None, None
    if not saml_req:
        abort(400, "Missing SAMLRequest")
    try:
        req_info = idp.parse_authn_request(saml_req, binding, relay_state=relay, sigalg=sigalg, signature=signature)
    except Exception as exc:  # unsigned / wrong signature / unknown SP / bad destination ...
        log.warning("REJECTED AuthnRequest (%s): %s", type(exc).__name__, exc)
        abort(400, f"AuthnRequest rejected: {type(exc).__name__}")
    msg = req_info.message
    log.info("AuthnRequest accepted: id=%s issuer=%s binding=%s signature=VERIFIED", msg.id, msg.issuer.text,
             "HTTP-Redirect" if binding == BINDING_HTTP_REDIRECT else "HTTP-POST")
    token = secrets.token_urlsafe(24)
    PENDING[token] = {"req": req_info, "relay": relay, "t": time.time()}
    for k in [k for k, v in PENDING.items() if time.time() - v["t"] > 600]:
        PENDING.pop(k, None)
    session["pending"] = token
    return redirect("/continue")


@app.get("/sso/redirect")
def sso_redirect():
    return _accept_request(BINDING_HTTP_REDIRECT)


@app.post("/sso/post")
def sso_post():
    return _accept_request(BINDING_HTTP_POST)


@app.get("/continue")
def continue_flow():
    if not session.get("pending") or session["pending"] not in PENDING:
        abort(400, "No pending SAML request")
    if session.get("user"):
        log.info("IdP session found for %s -> SSO without a new login", session["user"])
        return _issue_response()
    return redirect("/login")


LOGIN_FORM = """<h1>Sign in</h1><div class="sub">Identity Provider &middot; {{ eid }}</div>
{% if error %}<div class="err">{{ error }}</div>{% endif %}
<form method="post" action="/login">
 <label>Username</label><input name="username" autofocus autocomplete="username">
 <label>Password</label><input name="password" type="password" autocomplete="current-password">
 <button>Sign in</button></form>
<p><small>Test users: alice / alice123 &nbsp;|&nbsp; bob / bob123</small></p>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = USERS.get(request.form.get("username", ""))
        if u and check_password_hash(u["password_hash"], request.form.get("password", "")):
            session["user"] = request.form["username"]
            log.info("User %s authenticated (password)", session["user"])
            return redirect("/continue") if session.get("pending") else redirect("/")
        error = "Invalid username or password"
        log.warning("Failed login for %r", request.form.get("username"))
    return render("Sign in", render_template_string(LOGIN_FORM, eid=ENTITY_ID, error=error))


def _issue_response():
    pend = PENDING.pop(session.pop("pending"), None)
    if not pend:
        abort(400, "Request expired")
    req_info, relay = pend["req"], pend["relay"]
    msg = req_info.message
    sp_entity_id = req_info.sender()
    # The ACS URL comes from the SP METADATA (not from the request) - an attacker cannot redirect the assertion.
    acs_url = idp.config.metadata.service(sp_entity_id, "spsso_descriptor", "assertion_consumer_service")
    acs = next(iter(acs_url.values()))[0] if isinstance(acs_url, dict) else acs_url[0]
    destination = acs["location"]
    if msg.assertion_consumer_service_url and msg.assertion_consumer_service_url != destination:
        abort(400, "AssertionConsumerServiceURL does not match the SP metadata")

    username = session["user"]
    u = USERS[username]
    identity = {"uid": [username], "mail": [u["email"]], "displayName": [u["display_name"]], "role": [u["role"]]}
    name_id = NameID(format=NAMEID_FORMAT_EMAILADDRESS, text=u["email"], sp_name_qualifier=sp_entity_id)

    response = idp.create_authn_response(
        identity,
        in_response_to=msg.id,
        destination=destination,
        sp_entity_id=sp_entity_id,
        name_id=name_id,
        userid=u["email"],
        authn={"class_ref": PASSWORD, "authn_auth": ENTITY_ID},
        sign_response=True,
        sign_assertion=True,
        encrypt_assertion=True,
        encrypt_assertion_self_contained=False,
        # encrypt_cert_assertion is left unset on purpose: pysaml2 then takes the
        # <KeyDescriptor use="encryption"> certificate from the imported SP metadata.
    )
    http_args = idp.apply_binding(BINDING_HTTP_POST, str(response), destination, relay, response=True)
    log.info("Response issued to %s (ACS %s): assertion signed+encrypted, response signed, in_response_to=%s",
             sp_entity_id, destination, msg.id)
    return make_response(http_args["data"])


@app.get("/logout")
def logout():
    session.clear()
    back = request.args.get("return")
    if back and back.startswith("https://sp.example.com/"):
        return redirect(back)
    return render("Logged out", "<h1>Logged out</h1><div class='sub'>IdP session ended.</div>"
                                "<p><a style='color:#a5b4fc' href='/login'>Sign in again</a></p>")


@app.errorhandler(400)
def bad_request(e):
    return render("Error", f"<h1>Request rejected</h1><div class='err'>{escape(str(e.description))}</div>"), 400


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
