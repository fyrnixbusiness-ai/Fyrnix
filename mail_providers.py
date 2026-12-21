"""Provider-neutral Gmail and Microsoft 365 OAuth/mail API helpers.

No credentials or network calls are made at import time. Callers must persist
encrypted tokens per company and invoke send_reply only after human approval.
"""
import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

from cryptography.fernet import Fernet, InvalidToken
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired


PROVIDERS = {
    "google": {
        "authorize": "https://accounts.google.com/o/oauth2/v2/auth",
        "token": "https://oauth2.googleapis.com/token",
        "api": "https://gmail.googleapis.com/gmail/v1",
        "scopes": [
            "openid", "email",
            "https://www.googleapis.com/auth/gmail.readonly",
            "https://www.googleapis.com/auth/gmail.send",
        ],
    },
    "microsoft": {
        "authorize": "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
        "token": "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        "api": "https://graph.microsoft.com/v1.0",
        "scopes": ["openid", "email", "offline_access", "User.Read", "Mail.Read", "Mail.Send"],
    },
}


class MailProviderError(RuntimeError):
    """Safe-to-display provider integration error."""


def _provider_config(provider, tenant="common"):
    if provider not in PROVIDERS:
        raise ValueError("Unsupported mail provider.")
    config = dict(PROVIDERS[provider])
    if provider == "microsoft":
        config["authorize"] = config["authorize"].format(tenant=urllib.parse.quote(tenant, safe=""))
        config["token"] = config["token"].format(tenant=urllib.parse.quote(tenant, safe=""))
    return config


def build_authorization_url(provider, client_id, redirect_uri, state, tenant="common"):
    if not all((client_id, redirect_uri, state)):
        raise ValueError("OAuth client ID, redirect URI and state are required.")
    config = _provider_config(provider, tenant)
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(config["scopes"]),
        "state": state,
        "response_mode": "query",
    }
    if provider == "google":
        params.update(access_type="offline", prompt="consent", include_granted_scopes="true")
    return config["authorize"] + "?" + urllib.parse.urlencode(params)


def create_oauth_state(secret_key, company_id, user_id, provider):
    if not all((secret_key, company_id, user_id, provider)):
        raise ValueError("OAuth state context is incomplete.")
    serializer = URLSafeTimedSerializer(secret_key, salt="guestflow-mail-oauth-v1")
    return serializer.dumps({"company_id": str(company_id), "user_id": str(user_id), "provider": provider})


def verify_oauth_state(secret_key, state, max_age=600):
    serializer = URLSafeTimedSerializer(secret_key, salt="guestflow-mail-oauth-v1")
    try:
        payload = serializer.loads(state, max_age=max_age)
    except (BadSignature, SignatureExpired, TypeError) as exc:
        raise MailProviderError("The mailbox connection request expired or is invalid.") from exc
    if not isinstance(payload, dict) or not all(payload.get(k) for k in ("company_id", "user_id", "provider")):
        raise MailProviderError("The mailbox connection request is incomplete.")
    if payload["provider"] not in PROVIDERS:
        raise MailProviderError("The mailbox provider is not supported.")
    return payload


def encrypt_token(token, encryption_key):
    if not token or not encryption_key:
        raise ValueError("Token and MAIL_TOKEN_ENCRYPTION_KEY are required.")
    try:
        return Fernet(encryption_key.encode("ascii")).encrypt(token.encode("utf-8")).decode("ascii")
    except (ValueError, TypeError) as exc:
        raise ValueError("MAIL_TOKEN_ENCRYPTION_KEY must be a valid Fernet key.") from exc


def decrypt_token(ciphertext, encryption_key):
    if not ciphertext or not encryption_key:
        raise ValueError("Encrypted token and MAIL_TOKEN_ENCRYPTION_KEY are required.")
    try:
        return Fernet(encryption_key.encode("ascii")).decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError) as exc:
        raise MailProviderError("Stored mailbox credentials could not be decrypted.") from exc


def _request(url, method="GET", data=None, access_token=None, headers=None, timeout=20):
    request_headers = {"Accept": "application/json"}
    if access_token:
        request_headers["Authorization"] = "Bearer " + access_token
    if headers:
        request_headers.update(headers)
    body = data
    if isinstance(data, (dict, list)):
        body = json.dumps(data).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read()
            if not raw:
                return {}
            return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # Never include response bodies or tokens in logs or user-facing errors.
        if exc.code in (401, 403):
            raise MailProviderError("The mailbox authorization is no longer valid. Reconnect the mailbox.") from exc
        raise MailProviderError("The mail provider request failed. Please try again later.") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise MailProviderError("The mail provider could not be reached. Please try again later.") from exc


def exchange_authorization_code(provider, code, client_id, client_secret, redirect_uri, tenant="common"):
    if not all((code, client_id, client_secret, redirect_uri)):
        raise ValueError("OAuth authorization code and client credentials are required.")
    config = _provider_config(provider, tenant)
    form = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
        "scope": " ".join(config["scopes"]),
    }).encode("utf-8")
    return _request(config["token"], method="POST", data=form,
                    headers={"Content-Type": "application/x-www-form-urlencoded"})


def refresh_access_token(provider, refresh_token, client_id, client_secret, tenant="common"):
    if not all((refresh_token, client_id, client_secret)):
        raise ValueError("Refresh token and client credentials are required.")
    config = _provider_config(provider, tenant)
    form = urllib.parse.urlencode({
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": " ".join(config["scopes"]),
    }).encode("utf-8")
    return _request(config["token"], method="POST", data=form,
                    headers={"Content-Type": "application/x-www-form-urlencoded"})


def _header(headers, name):
    wanted = name.lower()
    for item in headers or []:
        if item.get("name", "").lower() == wanted:
            return item.get("value", "")
    return ""


def _decode_b64url(value):
    if not value:
        return ""
    value += "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value.encode("ascii")).decode("utf-8", errors="replace")


def _gmail_body(payload):
    parts = []
    def walk(part):
        mime = part.get("mimeType", "")
        data = (part.get("body") or {}).get("data")
        if data and mime in ("text/plain", "text/html"):
            decoded = _decode_b64url(data)
            if mime == "text/plain":
                parts.append(decoded)
        for child in part.get("parts", []):
            walk(child)
    walk(payload or {})
    return "\n".join(parts).strip()


def fetch_messages(provider, access_token, page_size=50, page_token=None, tenant="common"):
    """Fetch a page of inbound messages in a normalized, provider-neutral shape."""
    if not access_token:
        raise ValueError("An access token is required.")
    config = _provider_config(provider, tenant)
    page_size = max(1, min(int(page_size), 100))
    if provider == "google":
        params = {"maxResults": page_size, "q": "in:inbox"}
        if page_token:
            params["pageToken"] = page_token
        listing = _request(config["api"] + "/users/me/messages?" + urllib.parse.urlencode(params),
                           access_token=access_token)
        messages = []
        for item in listing.get("messages", []):
            raw = _request(config["api"] + "/users/me/messages/" + urllib.parse.quote(item["id"], safe="") + "?format=full",
                           access_token=access_token)
            payload = raw.get("payload", {})
            headers = payload.get("headers", [])
            messages.append({
                "provider_message_id": raw.get("id"),
                "provider_thread_id": raw.get("threadId"),
                "internet_message_id": _header(headers, "Message-ID"),
                "in_reply_to": _header(headers, "In-Reply-To"),
                "from": _header(headers, "From"),
                "to": _header(headers, "To"),
                "subject": _header(headers, "Subject"),
                "received_at": raw.get("internalDate"),
                "body": _gmail_body(payload),
                "snippet": raw.get("snippet", ""),
            })
        return {"messages": messages, "next_page_token": listing.get("nextPageToken")}
    params = {
        "$top": page_size,
        "$select": "id,conversationId,internetMessageId,subject,from,toRecipients,receivedDateTime,body,internetMessageHeaders",
        "$orderby": "receivedDateTime desc",
    }
    if page_token:
        params["$skiptoken"] = page_token
    result = _request(config["api"] + "/me/messages?" + urllib.parse.urlencode(params),
                      access_token=access_token)
    messages = []
    for raw in result.get("value", []):
        sender = (raw.get("from") or {}).get("emailAddress") or {}
        recipients = [x.get("emailAddress", {}).get("address", "") for x in raw.get("toRecipients", [])]
        headers = {x.get("name", "").lower(): x.get("value", "") for x in raw.get("internetMessageHeaders", [])}
        messages.append({
            "provider_message_id": raw.get("id"),
            "provider_thread_id": raw.get("conversationId"),
            "internet_message_id": raw.get("internetMessageId"),
            "in_reply_to": headers.get("in-reply-to", ""),
            "from": sender.get("address", ""),
            "to": ", ".join(recipients),
            "subject": raw.get("subject", ""),
            "received_at": raw.get("receivedDateTime", ""),
            "body": (raw.get("body") or {}).get("content", ""),
            "snippet": "",
        })
    next_link = result.get("@odata.nextLink", "")
    next_token = urllib.parse.parse_qs(urllib.parse.urlparse(next_link).query).get("$skiptoken", [None])[0]
    return {"messages": messages, "next_page_token": next_token}


def send_reply(provider, access_token, message, reply_text, tenant="common"):
    """Send a human-approved reply while retaining the provider conversation/thread."""
    required = ("provider_message_id", "to", "subject")
    if not all(message.get(key) for key in required) or not reply_text.strip():
        raise ValueError("Original message identifiers, recipient, subject and reply text are required.")
    config = _provider_config(provider, tenant)
    if provider == "google":
        mime = EmailMessage()
        mime["To"] = message["to"]
        mime["Subject"] = message["subject"] if message["subject"].lower().startswith("re:") else "Re: " + message["subject"]
        if message.get("internet_message_id"):
            mime["In-Reply-To"] = message["internet_message_id"]
            mime["References"] = message["internet_message_id"]
        mime.set_content(reply_text)
        raw = base64.urlsafe_b64encode(mime.as_bytes()).decode("ascii").rstrip("=")
        payload = {"raw": raw, "threadId": message.get("provider_thread_id")}
        return _request(config["api"] + "/users/me/messages/send", method="POST",
                        data=payload, access_token=access_token)
    message_id = urllib.parse.quote(message["provider_message_id"], safe="")
    return _request(config["api"] + "/me/messages/" + message_id + "/reply",
                    method="POST", data={"comment": reply_text}, access_token=access_token)
