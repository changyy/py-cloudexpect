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


def profile_files() -> tuple[str, str]:
    """Where the AWS SDKs read profiles from (config, credentials), as given or the defaults."""
    import os
    return (os.environ.get("AWS_CONFIG_FILE") or "~/.aws/config",
            os.environ.get("AWS_SHARED_CREDENTIALS_FILE") or "~/.aws/credentials")


def profile_names() -> list[str]:
    """The profiles configured on this machine, read from the files themselves (no boto3 needed)."""
    import configparser
    import os
    names: set[str] = set()
    config, creds = profile_files()
    for path, is_config in ((config, True), (creds, False)):
        cp = configparser.RawConfigParser()
        try:
            cp.read(os.path.expanduser(path))
        except (configparser.Error, OSError, UnicodeDecodeError):
            continue
        for section in cp.sections():
            if is_config and section.startswith("profile "):
                names.add(section[len("profile "):].strip())
            elif is_config and section != "default":
                continue                          # [sso-session ...], [services ...]: not profiles
            else:
                names.add(section.strip())
    return sorted(n for n in names if n)


def profiles_help() -> str:
    """The help's AWS section: the profiles there are, how to use, check and make one. All of it, no links."""
    import os
    config, creds = profile_files()
    names = profile_names()
    return "\n".join([
        f"AWS profiles (for --profile), from {config} and {creds}:",
        f"  {', '.join(names) if names else '(none yet: make one, below)'}",
        f"  AWS_PROFILE: {os.environ.get('AWS_PROFILE') or '(not set)'}",
        "",
        "  Use one:          cloudexpect COMMAND --profile NAME   (or: export AWS_PROFILE=NAME)",
        "  Signed out:       aws sso login --profile NAME         (--use-device-code without a browser)",
        "  Which account:    aws sts get-caller-identity --profile NAME",
        "",
        "  Make one (IAM Identity Center / SSO, AWS CLI v2), answers from your AWS admin:",
        "    aws configure sso",
        "      SSO session name: my-org",
        "      SSO start URL: https://my-org.awsapps.com/start",
        "      SSO region: us-east-1",
        "      -> sign in in the browser, pick the account and a read-only role (e.g. ReadOnlyAccess)",
        "      Default client Region: ap-northeast-1",
        "      Profile name: demo-readonly",
        "    It's saved in the config file above; a second profile with a build role is only for apply / destroy.",
        "  In CI: no profile; give the job a role (instance / task role, OIDC) and leave out --profile.",
    ])


class ClientFactory(Protocol):
    def __call__(self, service: str, region: str): ...


def boto3_factory(profile: str | None = None) -> Callable[[str, str], object]:
    try:
        import boto3
    except ImportError as e:  # pragma: no cover - depends on the install
        raise SystemExit("cloudexpect: AWS checks need boto3: pip install 'cloudexpect[aws]'") from e
    from botocore.config import Config as BotoConfig

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    cache: dict[tuple[str, str], object] = {}
    # An unreachable endpoint (a region blocked on the network) costs seconds, not minutes.
    config = BotoConfig(connect_timeout=5, read_timeout=60, retries={"mode": "standard", "max_attempts": 3})

    def make(service: str, region: str):
        key = (service, region)
        if key not in cache:
            cache[key] = session.client(service, region_name=region, config=config)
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
