"""AWS access: a client factory (boto3 by default, replaceable in tests) and error classification.

Checks and plans only call Describe / List / Get. Only `apply` / `destroy` (cloudexpect.build) create or
delete, with the identity they are given.
"""
from __future__ import annotations

import re
from typing import Callable, Protocol

SIGN_IN_ERRORS = {"NoCredentialsError", "TokenRetrievalError", "UnauthorizedSSOTokenError", "SSOTokenLoadError",
                  "ProfileNotFound", "NoRegionError", "PartialCredentialsError", "CredentialRetrievalError"}
DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedAccess"}


class ClientFactory(Protocol):
    def __call__(self, service: str, region: str): ...


def boto3_factory(profile: str | None = None) -> Callable[[str, str], object]:
    try:
        import boto3
    except ImportError as e:  # pragma: no cover - depends on the install
        raise SystemExit("cloudexpect: AWS checks need boto3: pip install 'cloudexpect[aws]'") from e
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    cache: dict[tuple[str, str], object] = {}

    def make(service: str, region: str):
        key = (service, region)
        if key not in cache:
            cache[key] = session.client(service, region_name=region)
        return cache[key]

    return make


def error_code(e: BaseException) -> str:
    resp = getattr(e, "response", None)
    if isinstance(resp, dict):
        return str(resp.get("Error", {}).get("Code", ""))
    return ""


def classify(e: BaseException) -> str:
    """'sign-in' | 'denied' | 'other'"""
    if type(e).__name__ in SIGN_IN_ERRORS or error_code(e) in {"ExpiredToken", "ExpiredTokenException"}:
        return "sign-in"
    if error_code(e) in DENIED_CODES:
        return "denied"
    return "other"


LAYERS = [  # (phrase in the refusal, layer, what to do)
    ("service control polic", "an SCP denies it",
     "An organization SCP denies it: change the SCP in the management account, or the request (region, tags, type)."),
    ("permissions boundary", "the permissions boundary denies it",
     "The identity's permissions boundary denies it: change the boundary."),
    ("explicit deny in an identity-based policy", "an explicit Deny in the identity's own policy",
     "The identity's own policy denies it (e.g. a source IP limit): check your IP / the Deny statement."),
    ("explicit deny in a resource-based policy", "the resource policy denies it", "The resource's policy denies it."),
    ("session policy", "the session policy denies it", "The session policy denies it."),
    ("no identity-based policy allows", "the identity's policy doesn't allow it",
     "Add the action to the identity's policy. If your policy file already has it, the deployed copy is "
     "older than the file: deploy / paste it again."),
]
_ACTION_RE = re.compile(r"perform:?\s+([a-z0-9-]+:[A-Za-z0-9]+)")


def explain_denied(e: BaseException) -> tuple[str, str, str]:
    """(action, layer, what to do) from an AWS refusal message; empty strings when unknown."""
    text = str(e)
    m = _ACTION_RE.search(text)
    action = m.group(1) if m else ""
    for phrase, layer, todo in LAYERS:
        if phrase in text:
            return action, layer, todo
    return action, "", "The identity is not allowed to do this; check its policies."


def short(e: BaseException) -> str:
    msg = str(e).split(" Encoded authorization failure message:")[0]
    return msg.splitlines()[0] if msg else type(e).__name__
