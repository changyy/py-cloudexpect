"""AWS access: a client factory (boto3 by default, replaceable in tests) and error classification.

cloudexpect only ever calls Describe / List / Get APIs.
"""
from __future__ import annotations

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


def short(e: BaseException) -> str:
    msg = str(e).split(" Encoded authorization failure message:")[0]
    return msg.splitlines()[0] if msg else type(e).__name__
