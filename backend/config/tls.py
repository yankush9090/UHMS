"""TLS helpers for connections to PostgreSQL, Redis and RabbitMQ.

Certificate and hostname verification are always on when TLS is enabled: there is intentionally no
"insecure" or "skip verification" option. A private CA is supported through ``*_TLS_CA_FILE``; without
it the platform trust store is used.
"""

from __future__ import annotations

import os
import ssl


class TlsConfigurationError(ValueError):
    """Raised when TLS settings are incomplete or reference unusable files."""


def check_readable_file(setting: str, path: str | None) -> None:
    if path is None:
        return
    if not os.path.isfile(path):
        raise TlsConfigurationError(f"{setting} '{path}' is not a file.")
    if not os.access(path, os.R_OK):
        raise TlsConfigurationError(f"{setting} '{path}' is not readable.")


def build_client_ssl_context(
    ca_file: str | None,
    client_cert_file: str | None = None,
    client_key_file: str | None = None,
) -> ssl.SSLContext:
    """Return a verifying client context (TLS >= 1.2, CERT_REQUIRED, hostname check)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    else:
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    if client_cert_file:
        context.load_cert_chain(certfile=client_cert_file, keyfile=client_key_file)
    return context
