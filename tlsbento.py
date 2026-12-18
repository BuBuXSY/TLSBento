#!/usr/bin/env python3
"""Inspect the HTTPS handshake for one explicitly selected endpoint."""
import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys

PEM = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def host_name(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        host = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise argparse.ArgumentTypeError("invalid hostname") from None
    if not 0 < len(host) <= 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in host.split(".")
    ):
        raise argparse.ArgumentTypeError("use one DNS hostname or unbracketed IP, not a URL")
    return host


def field(pattern, value):
    m = re.search(pattern, value, re.M)
    return m.group(1).strip() if m else None


def openssl(bin_path, args, timeout, data=""):
    return subprocess.run(
        [bin_path, *args], input=data, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout,
        env={**os.environ, "LC_ALL": "C"}, check=False,
    )


def inspect(host, port, timeout, ca_file, warn_days=30):
    binary = shutil.which("openssl")
    if not binary:
        raise RuntimeError("OpenSSL CLI is required")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    destination = f"[{host}]:{port}" if ip and ip.version == 6 else f"{host}:{port}"
    args = ["s_client", "-connect", destination, "-showcerts", "-verify_return_error"]
    args += ["-verify_ip", host, "-noservername"] if ip else [
        "-servername", host, "-verify_hostname", host
    ]
    if ca_file:
        args += ["-CAfile", os.path.abspath(ca_file)]
    handshake = openssl(binary, args, timeout)
    if handshake.returncode or not re.search(
        r"^\s*Verify return code: 0 \(ok\)\s*$", handshake.stdout, re.M
    ):
        if "certificate verify failed" in handshake.stderr or "verify error:" in handshake.stderr:
            raise RuntimeError("certificate trust or endpoint identity verification failed")
        raise RuntimeError("TLS handshake failed or peer verification was not confirmed")
    chain = PEM.findall(handshake.stdout)
    if not chain:
        raise RuntimeError("server did not present a parseable leaf certificate")
    certificate = openssl(binary, ["x509", "-noout", "-text", "-enddate"], timeout, chain[0])
    if certificate.returncode:
        raise RuntimeError("unable to decode verified leaf certificate")
    # Translation from OpenSSL output is observational: do not infer from key type.
    group = field(r"^Negotiated TLS\S* group:\s*([A-Za-z0-9_-]+)\s*$", handshake.stdout)
    if not group:
        group = field(r"^Server Temp Key:\s*(?:ECDH,\s*)?([A-Za-z0-9_-]+),\s*\d+ bits", handshake.stdout)
    expiry = field(r"^notAfter=(.+)$", certificate.stdout)
    expires_at = dt.datetime.strptime(expiry, "%b %d %H:%M:%S %Y GMT").replace(
        tzinfo=dt.timezone.utc
    ) if expiry else None
    seconds_remaining = (
        (expires_at - dt.datetime.now(dt.timezone.utc)).total_seconds() if expires_at else None
    )
    expiry_status = (
        "unknown" if seconds_remaining is None else
        "warning" if seconds_remaining <= warn_days * 86400 else "ok"
    )
    return {
        "schema_version": 1,
        "target": {"host": host, "port": port},
        "verified": True,
        "tls_version": field(r"^(?:New|Reused),\s*(TLSv\d(?:\.\d)?),", handshake.stdout),
        "cipher": field(r"^(?:New|Reused),[^\n]+?Cipher is\s*([^\n]+)", handshake.stdout),
        "negotiated_group": group,
        "negotiated_group_status": "observed" if group else "unknown",
        "certificate": {
            "presented_chain_length": len(chain),
            "leaf_public_key_algorithm": field(r"^\s*Public Key Algorithm:\s*([^\n]+)", certificate.stdout),
            "leaf_public_key_curve": field(r"^\s*ASN1 OID:\s*([^\n]+)", certificate.stdout),
            "leaf_certificate_signature_algorithm": field(r"^\s*Signature Algorithm:\s*([^\n]+)", certificate.stdout),
            "expires_at_utc": expires_at.isoformat() if expires_at else None,
            "days_remaining": int(seconds_remaining // 86400) if seconds_remaining is not None else None,
            "expiry_status": expiry_status,
            "expiry_warning_threshold_days": warn_days,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", type=host_name)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=8)
    parser.add_argument("--ca-file", help="Optional PEM CA file (verification stays enabled)")
    parser.add_argument("--warn-days", type=int, default=30,
                        help="Warn when validity left is at most these days (default: 30)")
    parser.add_argument("--fail-on-expiry-warning", action="store_true",
                        help="Exit 3 on an expiry warning; exit 1 if expiry is unknown")
    args = parser.parse_args()
    if not 1 <= args.warn_days <= 3650:
        parser.error("--warn-days must be in 1–3650")
    if not (1 <= args.port <= 65535 and 0 < args.timeout <= 60):
        parser.error("port must be in 1–65535 and timeout in (0, 60] seconds")
    try:
        result = inspect(args.host, args.port, args.timeout, args.ca_file, args.warn_days)
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(str(exc) if isinstance(exc, RuntimeError) else "local OpenSSL error or timeout", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if args.fail_on_expiry_warning:
        return {"ok": 0, "warning": 3, "unknown": 1}[result["certificate"]["expiry_status"]]
    return 0


if __name__ == "__main__":
    sys.exit(main())
