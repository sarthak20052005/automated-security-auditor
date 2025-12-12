# modules/ssl_scanner.py
"""
Robust SSL/TLS scanner helper.

Behavior:
- Prefer sslyze (if installed) for comprehensive scans.
- If sslyze unavailable or incomplete, perform a lightweight fallback TLS handshake
  using Python's ssl + socket to retrieve certificate info and infer TLS support.
- Normalize certificate data into a consistent dict:
    {
      "subject": { "commonName": "...", ... } or string,
      "issuer": { ... } or string,
      "not_valid_before": "raw-date-string",
      "not_valid_after": "raw-date-string",
      "is_expired": bool
    }
- Return structured results with flags for TLS version support, weak ciphers, heartbleed, ROBOT, etc.

No external libraries are added. This file is defensive: missing sslyze is tolerated.
"""
from typing import Dict, Any, Optional, Tuple, List
import logging
import socket
import ssl
import datetime
import time
import traceback

logger = logging.getLogger(__name__)

# Try to import sslyze; if unavailable, we'll continue with fallback behavior
try:
    from sslyze import (
        Scanner,
        ServerScanRequest,
        ServerNetworkLocation,
        ScanCommand,
        ServerNetworkConfiguration,
        ServerScanStatusEnum
    )
    _HAS_SSLYZE = True
except Exception:
    _HAS_SSLYZE = False
    logger.debug("sslyze not available; will use fallback TLS handshake only.")


def _rfc4514_to_dict(rfc4514_str: str) -> Dict[str, str]:
    """
    Convert a simple RDN string (rfc4514) into a small dict mapping thing->value.
    This is a best-effort parser for display/consistency.
    Example: 'CN=example.com, O=Example Ltd, C=US' -> {'CN': 'example.com', 'O': 'Example Ltd', 'C': 'US'}
    """
    out = {}
    if not rfc4514_str:
        return out
    # split on unescaped commas (simple approach)
    parts = [p.strip() for p in rfc4514_str.split(",")]
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _parse_peercert_dict(peercert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Normalize the dictionary returned by SSLSocket.getpeercert() into our expected structure.
    """
    out: Dict[str, Any] = {}
    if not peercert:
        return out

    def _name_to_dict(name_seq):
        d = {}
        # name_seq typically is a sequence-of-sequence-of-tuples
        try:
            for rdn in name_seq:
                for pair in rdn:
                    if isinstance(pair, tuple) and len(pair) == 2:
                        k, v = pair
                        d[k] = v
        except Exception:
            pass
        return d

    out["subject"] = _name_to_dict(peercert.get("subject")) or {}
    out["issuer"] = _name_to_dict(peercert.get("issuer")) or {}
    out["not_valid_before"] = peercert.get("notBefore") or ""
    out["not_valid_after"] = peercert.get("notAfter") or ""
    # compute expiry flag best-effort
    out["is_expired"] = False
    try:
        na = out["not_valid_after"]
        if na:
            # typical format: 'Jun 12 23:59:59 2026 GMT'
            try:
                dt = datetime.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z")
            except Exception:
                try:
                    dt = datetime.datetime.fromisoformat(na)
                except Exception:
                    dt = None
            if dt:
                out["is_expired"] = dt < datetime.datetime.utcnow()
    except Exception:
        out["is_expired"] = False
    return out


def _parse_sslyze_cert_object(cert_obj: Any) -> Dict[str, Any]:
    """
    Convert sslyze certificate object (as returned in certificate_deployment.received_certificate_chain[0])
    into normalized dict.
    """
    out: Dict[str, Any] = {}
    if not cert_obj:
        return out
    # cert_obj may have rfc4514_string methods; use them if available
    try:
        subj = cert_obj.subject.rfc4514_string() if hasattr(cert_obj, "subject") else ""
    except Exception:
        subj = ""
    try:
        issuer = cert_obj.issuer.rfc4514_string() if hasattr(cert_obj, "issuer") else ""
    except Exception:
        issuer = ""
    try:
        nvb = getattr(cert_obj, "not_valid_before", "") or ""
    except Exception:
        nvb = ""
    try:
        nva = getattr(cert_obj, "not_valid_after", "") or ""
    except Exception:
        nva = ""
    out["subject"] = _rfc4514_to_dict(subj) if isinstance(subj, str) else subj
    out["issuer"] = _rfc4514_to_dict(issuer) if isinstance(issuer, str) else issuer
    out["not_valid_before"] = str(nvb)
    out["not_valid_after"] = str(nva)

    # compute expiry flag best-effort (try multiple formats)
    out["is_expired"] = False
    if out["not_valid_after"]:
        try:
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
                try:
                    dt = datetime.datetime.strptime(out["not_valid_after"], fmt)
                    out["is_expired"] = dt < datetime.datetime.utcnow()
                    break
                except Exception:
                    continue
        except Exception:
            out["is_expired"] = False

    return out


def _parse_date_flexible(date_str: str) -> Optional[datetime.datetime]:
    """
    Try a few common formats and isoformat to parse certificate date strings.
    Return a datetime or None.
    """
    if not date_str:
        return None
    fmts = ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S")
    for fmt in fmts:
        try:
            return datetime.datetime.strptime(date_str, fmt)
        except Exception:
            continue
    try:
        return datetime.datetime.fromisoformat(date_str)
    except Exception:
        return None


def _fallback_tls_check(hostname: str, port: int = 443, timeout: float = 6.0) -> Dict[str, Any]:
    """
    Simple but robust TLS handshake using SNI to retrieve certificate details and infer TLS versions.
    Returns a dict:
    {
      "ok": bool,
      "error": Optional[str],
      "tls_1_0": bool, "tls_1_1": bool, "tls_1_2": bool, "tls_1_3": bool,
      "certificate_details": {...} or None
    }
    """
    out: Dict[str, Any] = {
        "ok": False,
        "error": None,
        "tls_1_0": False,
        "tls_1_1": False,
        "tls_1_2": False,
        "tls_1_3": False,
        "certificate_details": None
    }

    # Probe by restricting SSLContext versions if TLSVersion enum is available.
    try:
        TLSVersion = getattr(ssl, "TLSVersion", None)
        probes: List[Tuple[str, Any]] = []
        if TLSVersion is not None:
            # Map to the enum values if present
            try:
                probes.append(("tls_1_0", TLSVersion.TLSv1))
            except Exception:
                pass
            try:
                probes.append(("tls_1_1", TLSVersion.TLSv1_1))
            except Exception:
                pass
            try:
                probes.append(("tls_1_2", TLSVersion.TLSv1_2))
            except Exception:
                pass
            try:
                probes.append(("tls_1_3", TLSVersion.TLSv1_3))
            except Exception:
                pass

        # If we have probes list, attempt per-version handshake
        if probes:
            for name, tv in probes:
                try:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    # restrict context to a single version
                    try:
                        ctx.minimum_version = tv
                        ctx.maximum_version = tv
                    except Exception:
                        # older Python may not support these assignments; ignore
                        pass
                    with socket.create_connection((hostname, port), timeout=timeout) as sock:
                        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                            out[name] = True
                            # capture certificate details if not yet captured
                            if not out["certificate_details"]:
                                try:
                                    peercert = ssock.getpeercert()
                                    out["certificate_details"] = _parse_peercert_dict(peercert)
                                except Exception:
                                    # swallow parse errors here but continue probing
                                    logger.debug("peercert parse failed for %s version=%s", hostname, name, exc_info=True)
                except Exception:
                    continue
            out["ok"] = True
            # If we have no certificate details but handshake succeeded, attempt a general handshake to get it
            if not out["certificate_details"]:
                try:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with socket.create_connection((hostname, port), timeout=timeout) as sock:
                        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                            peercert = ssock.getpeercert()
                            out["certificate_details"] = _parse_peercert_dict(peercert)
                except Exception:
                    pass
            return out
    except Exception:
        # proceed to best-effort single handshake below
        logger.debug("versioned probing failed; falling back to single handshake", exc_info=True)

    # Best-effort single handshake (infer negotiated version)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                ver = (ssock.version() or "").lower()
                if "1.0" in ver:
                    out["tls_1_0"] = True
                if "1.1" in ver:
                    out["tls_1_1"] = True
                if "1.2" in ver:
                    out["tls_1_2"] = True
                if "1.3" in ver:
                    out["tls_1_3"] = True
                try:
                    peercert = ssock.getpeercert()
                    out["certificate_details"] = _parse_peercert_dict(peercert)
                except Exception:
                    out["certificate_details"] = None
        out["ok"] = True
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
        logger.debug("fallback handshake failed for %s:%d -> %s", hostname, port, out["error"])
    return out


def scan_ssl(hostname: str, port: int = 443, network_timeout: float = 30.0) -> Dict[str, Any]:
    """
    High-level SSL/TLS scan function.

    Returns dict with structure:
    {
      "supports_sslv2": bool,
      "supports_sslv3": bool,
      "supports_tls_1_0": bool,
      "supports_tls_1_1": bool,
      "supports_tls_1_2": bool,
      "supports_tls_1_3": bool,
      "heartbleed_vulnerable": bool,
      "robot_vulnerable": bool,
      "weak_ciphers_found": [..],
      "certificate_details": {...} or None,
      "error": Optional[str],
      "raw": {...} (optional internal debug info)
    }
    """
    results: Dict[str, Any] = {
        "supports_sslv2": False,
        "supports_sslv3": False,
        "supports_tls_1_0": False,
        "supports_tls_1_1": False,
        "supports_tls_1_2": False,
        "supports_tls_1_3": False,
        "heartbleed_vulnerable": False,
        "robot_vulnerable": False,
        "weak_ciphers_found": [],
        "certificate_details": None,
        "error": None,
        "raw": {}
    }

    # Resolve hostname: small retry for transient DNS hiccups
    last_dns_err = None
    ip_address: Optional[str] = None
    for attempt in range(2):
        try:
            ip_address = socket.gethostbyname(hostname)
            break
        except Exception as e:
            last_dns_err = e
            logger.debug("DNS attempt %d failed for %s: %s", attempt + 1, hostname, e)
            time.sleep(0.2)
    if not ip_address:
        results["error"] = f"DNS resolution failed: {last_dns_err}"
        return results

    logger.info("Starting SSL scan for %s (%s:%s)", hostname, ip_address, port)

    # Prefer sslyze if available
    if _HAS_SSLYZE:
        try:
            server_loc = ServerNetworkLocation(ip_address, port)
            network_config = ServerNetworkConfiguration(
                tls_server_name_indication=hostname,
                network_timeout=int(network_timeout)
            )
            scan_request = ServerScanRequest(
                server_location=server_loc,
                network_configuration=network_config,
                scan_commands={
                    ScanCommand.CERTIFICATE_INFO,
                    ScanCommand.SSL_2_0_CIPHER_SUITES,
                    ScanCommand.SSL_3_0_CIPHER_SUITES,
                    ScanCommand.TLS_1_0_CIPHER_SUITES,
                    ScanCommand.TLS_1_1_CIPHER_SUITES,
                    ScanCommand.TLS_1_2_CIPHER_SUITES,
                    ScanCommand.TLS_1_3_CIPHER_SUITES,
                    ScanCommand.HEARTBLEED,
                    ScanCommand.ROBOT,
                },
            )
            scanner = Scanner()
            scanner.queue_scans([scan_request])

            # get_results yields server scan results
            for scan_result in scanner.get_results():
                # If incomplete, record the reason and break to fallback
                if scan_result.scan_status != ServerScanStatusEnum.COMPLETED:
                    try:
                        reason = getattr(scan_result, "error_reason", None) or getattr(scan_result, "scan_run_error", None)
                        results["error"] = f"sslyze scan incomplete: {reason}"
                    except Exception:
                        results["error"] = "sslyze scan incomplete (no reason)"
                    # keep raw result for debugging
                    results["raw"]["sslyze_status"] = str(scan_result.scan_status)
                    break

                # SSLv2 / SSLv3
                try:
                    ssl2 = getattr(scan_result, "ssl_2_0_cipher_suites", None)
                    ssl3 = getattr(scan_result, "ssl_3_0_cipher_suites", None)
                    results["supports_sslv2"] = bool(ssl2 and getattr(ssl2, "accepted_cipher_suites", []))
                    results["supports_sslv3"] = bool(ssl3 and getattr(ssl3, "accepted_cipher_suites", []))
                except Exception:
                    pass

                # TLS 1.x
                try:
                    tls_10 = getattr(scan_result, "tls_1_0_cipher_suites", None)
                    tls_11 = getattr(scan_result, "tls_1_1_cipher_suites", None)
                    tls_12 = getattr(scan_result, "tls_1_2_cipher_suites", None)
                    tls_13 = getattr(scan_result, "tls_1_3_cipher_suites", None)

                    results["supports_tls_1_0"] = bool(tls_10 and getattr(tls_10, "accepted_cipher_suites", []))
                    results["supports_tls_1_1"] = bool(tls_11 and getattr(tls_11, "accepted_cipher_suites", []))
                    results["supports_tls_1_2"] = bool(tls_12 and getattr(tls_12, "accepted_cipher_suites", []))
                    results["supports_tls_1_3"] = bool(tls_13 and getattr(tls_13, "accepted_cipher_suites", []))

                    # collect weak ciphers from TLS1.2 as a reasonable sample
                    try:
                        if tls_12 and getattr(tls_12, "weak_cipher_suites", None):
                            results["weak_ciphers_found"] = [c.name for c in tls_12.weak_cipher_suites]
                    except Exception:
                        pass
                except Exception:
                    pass

                # heartbleed
                try:
                    hb = getattr(scan_result, "heartbleed", None)
                    if hb and getattr(hb, "is_vulnerable_to_heartbleed", False):
                        results["heartbleed_vulnerable"] = True
                except Exception:
                    pass

                # ROBOT probe
                try:
                    robot = getattr(scan_result, "robot", None)
                    if robot:
                        rname = getattr(getattr(robot, "robot_scan_result", None), "name", "")
                        if rname and "NOT_VULNERABLE" not in rname:
                            results["robot_vulnerable"] = True
                except Exception:
                    pass

                # Certificate: prefer sslyze's parsed certificate if present
                try:
                    certinfo = getattr(scan_result, "certificate_info", None)
                    if certinfo and getattr(certinfo, "certificate_deployment", None):
                        chain = getattr(getattr(certinfo, "certificate_deployment"), "received_certificate_chain", None)
                        if chain:
                            # pick the leaf cert (first)
                            cert_obj = chain[0]
                            parsed = _parse_sslyze_cert_object(cert_obj)
                            if parsed:
                                results["certificate_details"] = parsed
                except Exception:
                    logger.debug("Failed to parse sslyze certificate info", exc_info=True)

                # we only queued one scan; break after processing it
                break

        except Exception as e:
            # record sslyze exception and continue to fallback
            results["error"] = (results.get("error") or "") + f" sslyze exception: {type(e).__name__}: {e}"
            results["raw"]["sslyze_exception"] = traceback.format_exc()
            logger.debug("sslyze scanning failed: %s", e, exc_info=True)

    # Fallback: use our TLS handshake probe to fill in missing info.
    try:
        need_fallback = (
            not (results.get("supports_tls_1_2") or results.get("supports_tls_1_3"))
            or not results.get("certificate_details")
        )
        if need_fallback:
            fb = _fallback_tls_check(hostname, port=port, timeout=6.0)
            # merge TLS flags
            results["supports_tls_1_0"] = results.get("supports_tls_1_0") or fb.get("tls_1_0", False)
            results["supports_tls_1_1"] = results.get("supports_tls_1_1") or fb.get("tls_1_1", False)
            results["supports_tls_1_2"] = results.get("supports_tls_1_2") or fb.get("tls_1_2", False)
            results["supports_tls_1_3"] = results.get("supports_tls_1_3") or fb.get("tls_1_3", False)
            # certificate
            if not results.get("certificate_details") and fb.get("certificate_details"):
                results["certificate_details"] = fb.get("certificate_details")
            # record fallback error if present
            if fb.get("error"):
                results["raw"]["fallback_error"] = fb.get("error")
    except Exception as e:
        results["raw"]["fallback_exception"] = traceback.format_exc()
        logger.debug("fallback merge failed: %s", e, exc_info=True)

    # Ensure certificate_details is normalized to expected keys (prevent template blanks)
    try:
        cert = results.get("certificate_details") or {}
        # If certificate details are still empty, set None (reporting shows "Not available")
        if not cert:
            results["certificate_details"] = None
        else:
            # Ensure keys exist
            normalized = {
                "subject": cert.get("subject") or {},
                "issuer": cert.get("issuer") or {},
                "not_valid_before": cert.get("not_valid_before") or cert.get("notBefore") or "",
                "not_valid_after": cert.get("not_valid_after") or cert.get("notAfter") or ""
            }
            # compute expiry if not already present
            if "is_expired" not in cert:
                na = normalized["not_valid_after"]
                dt = _parse_date_flexible(na)
                normalized["is_expired"] = (dt < datetime.datetime.utcnow()) if dt else False
            else:
                normalized["is_expired"] = cert.get("is_expired", False)
            results["certificate_details"] = normalized
    except Exception:
        results["certificate_details"] = None

    return results


if __name__ == "__main__":
    # Quick manual test when running module directly
    import json
    logging.basicConfig(level=logging.INFO)
    test_hosts = ["example.com", "google.com"]
    for host in test_hosts:
        print("=== TEST:", host)
        out = scan_ssl(host)
        print(json.dumps(out, indent=2))
        print()
