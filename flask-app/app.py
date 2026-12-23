import os
import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import msgspec
import redis
from authlib.common.errors import AuthlibBaseError
from authlib.integrations.flask_client import OAuth
from authlib.jose import JsonWebKey, JsonWebToken
from flask import Flask, abort, redirect, render_template, request, session, url_for
from flask_session import Session
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from functools import wraps


def required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Required environment variable {name} is not set")
    return value


app = Flask(__name__)
app.config.update(
    SECRET_KEY=required_env("FLASK_SECRET"),
    SESSION_COOKIE_NAME="asm_sso_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    # Server-side sessions: the cookie holds only an opaque session ID;
    # user info, roles and the ID token live in Redis and expire with the session.
    SESSION_TYPE="redis",
    SESSION_REDIS=redis.from_url(required_env("REDIS_URL")),
    SESSION_PERMANENT=True,
    SESSION_KEY_PREFIX="asm_sso:",
)
Session(app)

# Absolute session lifetime, counted from login and never extended by activity.
# PERMANENT_SESSION_LIFETIME above is the 30-minute idle timeout; this caps the
# total. Keep it at or below Keycloak's SSO Session Max (10 hours).
SESSION_MAX_AGE_SECONDS = 8 * 60 * 60

# OIDC back-channel logout: at login we record which Flask session belongs to
# which Keycloak session ("sid" claim), so a logout token from Keycloak can end it.
redis_client = app.config["SESSION_REDIS"]
KC_SESSION_INDEX_PREFIX = "asm_sso_kcsid:"
BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
# Accept only Keycloak's RS256 signatures (blocks "alg": "none" and algorithm confusion).
logout_token_jwt = JsonWebToken(["RS256"])
# Set TRUST_PROXY=1 only when one trusted reverse proxy sits in front of this app.
if os.environ.get("TRUST_PROXY", "0") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:5000").rstrip("/")
NEXTCLOUD_URL = os.environ.get("NEXTCLOUD_URL", "http://localhost:8081").rstrip("/")
REALM = os.environ.get("KEYCLOAK_REALM", "ASM-SSO")
KEYCLOAK_BASE_URL = os.environ.get("KEYCLOAK_BASE_URL", "http://localhost:8080").rstrip("/")
METADATA_URL = os.environ.get(
    "OIDC_METADATA_URL",
    f"{KEYCLOAK_BASE_URL}/realms/{REALM}/.well-known/openid-configuration",
)

oauth = OAuth(app)
oauth.register(
    name="keycloak",
    client_id=os.environ.get("KC_CLIENT_ID", "Custom-Web-App"),
    client_secret=required_env("KC_CLIENT_SECRET"),
    server_metadata_url=METADATA_URL,
    client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256"},
)

def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped_view


def role_required(*required_roles):
    def decorator(view):
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            user_roles = session.get("roles", [])

            if not any(role in user_roles for role in required_roles):
                abort(403, "You do not have permission to access this resource.")

            return view(*args, **kwargs)
        return wrapped_view
    return decorator


@app.before_request
def enforce_session_max_age():
    # Ends logged-in sessions older than SESSION_MAX_AGE_SECONDS. Sessions with
    # no recorded login time (created before this check existed) are ended too.
    if not session.get("user"):
        return None
    login_at = session.get("login_at")
    if isinstance(login_at, (int, float)) and time.time() - login_at <= SESSION_MAX_AGE_SECONDS:
        return None
    session.clear()
    app.logger.warning("Session ended: maximum lifetime reached")
    return redirect(url_for("index"))

@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.context_processor
def common_template_values():
    # Values every page needs. Never includes tokens or session identifiers.
    keycloak_realm_url = f"{KEYCLOAK_BASE_URL}/realms/{REALM}"
    return {
        "user": session.get("user"),
        "roles": session.get("roles", []),
        "realm": REALM,
        "nextcloud_url": NEXTCLOUD_URL,
        "account_console_url": f"{keycloak_realm_url}/account",
        "kc_admin_url": f"{KEYCLOAK_BASE_URL}/admin/{REALM}/console/",
        "max_age": SESSION_MAX_AGE_SECONDS,
    }


LOGIN_HINT_PATTERN = re.compile(r"[A-Za-z0-9._%+@-]+")
ALLOWED_IDP_HINTS = {"google"}

ERROR_TITLES = {
    400: ("Something went wrong", "The request could not be completed. Please try again."),
    401: ("Sign-in required", "Please sign in to continue."),
    403: ("You don't have access", "Your account doesn't have permission to open this page."),
    404: ("Page not found", "The page you're looking for doesn't exist."),
    405: ("Not allowed", "This action isn't available here."),
    500: ("Something went wrong", "An unexpected error occurred. Please try again."),
}


@app.errorhandler(HTTPException)
def http_error(error):
    if error.code is None or error.code < 400:
        return error  # routing redirects (e.g. trailing slash) are not errors
    title, default_message = ERROR_TITLES.get(error.code, (error.name, error.description))
    # Use the route's own message when one was given (e.g. abort(400, "...")).
    message = error.description if error.description and error.description != type(error).description else default_message
    return render_template("error.html", code=error.code, title=title, message=message), error.code


@app.get("/")
def index():
    if not session.get("user"):
        return render_template("landing.html")
    return render_template(
        "home.html",
        page_title="Home",
        active="home",
        login_at=session.get("login_at"),
        today=datetime.now(timezone.utc).strftime("%A, %d %B %Y"),
    )


@app.get("/register")
def register():
    # Same Authorization Code + PKCE flow as /login; prompt=create opens Keycloak's registration form.
    return oauth.keycloak.authorize_redirect(f"{BASE_URL}{url_for('callback')}", prompt="create")


@app.get("/login")
def login():
    # Optional hints only shape the Keycloak page; the password is still entered at Keycloak.
    # login_hint pre-fills the username; idp=google skips straight to Google (kc_idp_hint).
    callback_url = f"{BASE_URL}{url_for('callback')}"
    extra = {}
    login_hint = (request.args.get("login_hint") or "").strip()
    if login_hint:
        if len(login_hint) > 254 or not LOGIN_HINT_PATTERN.fullmatch(login_hint):
            abort(400, "Please enter a valid username or email address.")
        extra["login_hint"] = login_hint
    idp = request.args.get("idp")
    if idp:
        if idp not in ALLOWED_IDP_HINTS:
            abort(400, "Unknown sign-in provider.")
        extra["kc_idp_hint"] = idp
    return oauth.keycloak.authorize_redirect(callback_url, **extra)


@app.get("/callback")
def callback():
    try:
        token = oauth.keycloak.authorize_access_token()
        userinfo = token.get("userinfo") or oauth.keycloak.userinfo(token=token)
    except AuthlibBaseError as exc:
        # Forged or replayed callbacks (state mismatch), invalid or reused codes,
        # IdP-reported errors and ID token validation failures all end here.
        # Log only the error code, never the request URL or error details.
        session.clear()
        app.logger.warning("OIDC callback rejected: %s", getattr(exc, "error", None) or type(exc).__name__)
        abort(400, "Sign-in could not be completed. Please start again.")
    if not userinfo or not userinfo.get("sub"):
        abort(401, "The identity provider did not return a valid user profile.")
    session.clear()
    session.permanent = True
    session["login_at"] = int(time.time())
    session["user"] = userinfo
    # Keep only the ID token needed to complete Keycloak's RP-initiated logout.
    session["id_token"] = token.get("id_token")
    realm_access = userinfo.get("realm_access", {})
    session["roles"] = [
        role for role in ("User", "Administrator")
        if role in realm_access.get("roles", [])
    ]
    # Issue a new session ID after authentication to prevent session fixation.
    # Runs last on purpose: Flask-Session's regenerate() does nothing on an empty
    # session, and Authlib has already removed its login state by this point.
    # It deletes the pre-login Redis entry and stores this data under a new ID.
    app.session_interface.regenerate(session)
    # Index for back-channel logout: Keycloak session ID -> this Flask session ID.
    kc_sid = userinfo.get("sid")
    if kc_sid:
        redis_client.set(KC_SESSION_INDEX_PREFIX + kc_sid, session.sid, ex=SESSION_MAX_AGE_SECONDS)

    return redirect(url_for("index"))


@app.post("/backchannel-logout")
def backchannel_logout():
    # Called server-to-server by Keycloak when an SSO session ends (e.g. logout from
    # Nextcloud). Trust comes only from the signed logout token, never from the caller.
    logout_token = request.form.get("logout_token", "")
    if not logout_token:
        abort(400)
    try:
        metadata = oauth.keycloak.load_server_metadata()
        keys = JsonWebKey.import_key_set(oauth.keycloak.fetch_jwk_set(force=True))
        claims = logout_token_jwt.decode(
            logout_token,
            keys,
            claims_options={
                "iss": {"essential": True, "value": metadata["issuer"]},
                "aud": {"essential": True, "value": os.environ.get("KC_CLIENT_ID", "Custom-Web-App")},
                "iat": {"essential": True},
                "exp": {"essential": True},
            },
        )
        claims.validate(leeway=30)
    except (AuthlibBaseError, ValueError, KeyError) as exc:
        app.logger.warning("Back-channel logout rejected: %s", getattr(exc, "error", None) or type(exc).__name__)
        abort(400)
    # OIDC Back-Channel Logout 1.0: must carry the logout event, must not carry a nonce.
    kc_sid = claims.get("sid")
    if BACKCHANNEL_LOGOUT_EVENT not in (claims.get("events") or {}) or "nonce" in claims or not kc_sid:
        app.logger.warning("Back-channel logout rejected: invalid logout token claims")
        abort(400)
    flask_sid = redis_client.getdel(KC_SESSION_INDEX_PREFIX + kc_sid)
    if flask_sid:
        redis_client.delete(app.config["SESSION_KEY_PREFIX"] + flask_sid.decode())
        app.logger.warning("Back-channel logout: Flask session ended")
    response = app.response_class(status=200)
    response.headers["Cache-Control"] = "no-store"
    return response

@app.get("/dashboard")
@login_required
@role_required("User", "Administrator")
def dashboard():
    return render_template(
        "dashboard.html",
        page_title="My account",
        active="account",
        user=session["user"],
        roles=session.get("roles", []),
        login_at=session.get("login_at"),
        max_age=SESSION_MAX_AGE_SECONDS,
        idle_seconds=redis_client.ttl(app.config["SESSION_KEY_PREFIX"] + session.sid),
        nextcloud_url=NEXTCLOUD_URL,
        realm=REALM,
    )


@app.get("/admin")
@login_required
@role_required("Administrator")
def admin():
    # Read-only overview of Flask sessions in Redis. Session IDs and tokens are never
    # passed to the template; only username, roles and timing.
    prefix = app.config["SESSION_KEY_PREFIX"]
    current_key = prefix + session.sid
    sessions, pre_login = [], 0
    for key in redis_client.scan_iter(match=prefix + "*", count=200):
        raw = redis_client.get(key)
        if raw is None:
            continue
        try:
            data = msgspec.msgpack.decode(raw)
        except msgspec.DecodeError:
            continue
        user = data.get("user") if isinstance(data, dict) else None
        if not user:
            pre_login += 1
            continue
        sessions.append({
            "username": user.get("preferred_username"),
            "roles": data.get("roles", []),
            "login_at": data.get("login_at"),
            "idle_seconds": max(redis_client.ttl(key), 0),
            "current": key.decode() == current_key,
        })
    sessions.sort(key=lambda s: s["login_at"] or 0, reverse=True)
    indexed = sum(1 for _ in redis_client.scan_iter(match=KC_SESSION_INDEX_PREFIX + "*", count=200))
    return render_template(
        "admin.html",
        page_title="Admin console",
        active="admin",
        user=session["user"],
        roles=session.get("roles", []),
        sessions=sessions,
        pre_login=pre_login,
        indexed=indexed,
        max_age=SESSION_MAX_AGE_SECONDS,
        realm=REALM,
    )


@app.template_filter("utc")
def format_utc(timestamp):
    if not isinstance(timestamp, (int, float)):
        return "—"
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

@app.get("/logout")
def logout():
    id_token = session.get("id_token")
    session.clear()
    metadata = oauth.keycloak.load_server_metadata()
    end_session_endpoint = metadata.get("end_session_endpoint")
    if not end_session_endpoint or not id_token:
        return redirect(url_for("index"))
    params = {
        "id_token_hint": id_token,
        "post_logout_redirect_uri": f"{BASE_URL}/",
        "client_id": os.environ.get("KC_CLIENT_ID", "Custom-Web-App"),
    }
    return redirect(f"{end_session_endpoint}?{urlencode(params)}")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))






