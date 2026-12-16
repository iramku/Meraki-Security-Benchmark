"""Post-quantum cryptography (PQC) readiness rows.

One row per cryptographic use the audit can see, or knows it cannot see. Nothing here is a
statement that a tunnel or SSID resists a quantum computer: every algorithm read from the API
today is classical.

External statements used in row text, all checked 2026-12-16:

- NIST IR 8547, "Transition to Post-Quantum Cryptography Standards": FINAL. NIST CSRC lists the
  final as published 2026-10-27, obsoleting the initial public draft of 2024-11-12. Only the status
  was verified (the DOI's PDF link returned 404), so no deprecation or disallowance years are cited.
  https://csrc.nist.gov/pubs/ir/8547/final
- FIPS 203 (ML-KEM, key establishment), final 2024-08-13. https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204 (ML-DSA, signatures), final 2024-08-13. https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205 (SLH-DSA, signatures), final 2024-08-13. https://csrc.nist.gov/pubs/fips/205/final
- ML-KEM on MX: a Cisco blog post of 2026-12-09 lists "27.1 for MX OS: Adds ML-KEM (FIPS 203) for
  AutoVPN". The post carries a when-and-if-available disclaimer. It says nothing about third-party
  peers or Client VPN.
  https://blogs.cisco.com/networking/understanding-quantum-risk-and-the-role-of-pqc-in-the-wan
- MX 27.1 timing: Meraki gives the MX 27.1 firmware timeframe as early CY 2027, and targets removal
  of DES, 3DES, MD5 and DH groups 1, 2 and 5 from MX VPN configuration for the same timeframe.
  https://documentation.meraki.com/SASE_and_SD-WAN/MX/Product_Information/Compatibility_and_Firmware/Insecure_Cipher_Deprecation
- ML-KEM-768 is documented for Auto VPN between Dashboard-managed IOS XE secure routers. That page
  describes IOS XE routers, not MX appliances, and puts third-party IPsec and Client VPN outside
  the feature's scope.
  https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/Architectures_and_Best_Practices/Auto_VPN_on_IOS_XE_Based_Cisco_Secure_Routers
- RFC 8784 (PPK) and RFC 9370 (additional IKEv2 key exchanges) on MX third-party peers: no Cisco or
  Meraki statement of support or non-support was found. The MX IPsec settings page mentions neither.
  https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/Configuration_Guides/Site-to-site_VPN/IPsec_VPN_Configuration_Settings
- Dashboard and API TLS: no Cisco statement about post-quantum key exchange was verified, so none
  is made.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from .checks.infrastructure import _ssid_security, _wpa_mode
from .checks.mx import _list_problem, _parse_date
from .checks.vpn import PRESET_POLICIES, _PHASES, _peer_crypto, resolve_peer_policy
from .client import Fetch
from .model import Config, Status, make_row_id

FIX = "Fix now by config"
HARDWARE = "Needs firmware or hardware"
VENDOR = "Waiting on vendor"
MANUAL = "Verify manually"
NOT_ASSESSED = "Not assessed"
BUCKETS = (FIX, HARDWARE, VENDOR, MANUAL, NOT_ASSESSED)

HIGH = "High"
LOWER = "Lower"


def _cite(*urls: str) -> str:
    return "; ".join(urls) + " (checked 2026-12-16)"


_NIST = ("https://csrc.nist.gov/pubs/ir/8547/final", "https://csrc.nist.gov/pubs/fips/203/final")
_SIGNATURES = ("https://csrc.nist.gov/pubs/fips/204/final", "https://csrc.nist.gov/pubs/fips/205/final")
_MX_IPSEC = ("https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/"
             "Configuration_Guides/Site-to-site_VPN/IPsec_VPN_Configuration_Settings")
_MX_DEPRECATION = ("https://documentation.meraki.com/SASE_and_SD-WAN/MX/Product_Information/"
                   "Compatibility_and_Firmware/Insecure_Cipher_Deprecation")
_CISCO_WAN = "https://blogs.cisco.com/networking/understanding-quantum-risk-and-the-role-of-pqc-in-the-wan"
_IOS_XE_AUTO_VPN = ("https://documentation.meraki.com/SASE_and_SD-WAN/MX/Design_and_Configure/"
                    "Architectures_and_Best_Practices/Auto_VPN_on_IOS_XE_Based_Cisco_Secure_Routers")

_PEER_SOURCE = _cite(*_NIST, _MX_IPSEC, _MX_DEPRECATION)
_TRACK = "Open a vendor question and track the answer as a supplier item (GV.SC, SA-4)."
_CLASSICAL = ("A stronger cipher, hash or classical DH group reduces exposure to other attacks but is "
              "not quantum resistant.")
_PEER_VENDOR = ("Ask Cisco and the remote peer's vendor whether this tunnel can use ML-KEM (FIPS 203), "
                "RFC 9370 or an RFC 8784 post-quantum PSK; we found no Meraki statement of support for "
                "third-party peers. " + _TRACK)
# Presets for which Meraki documents null encryption (see the MX cipher deprecation page above).
# zscaler_v2 is the modern replacement preset and is deliberately not included.
_NULL_PRESETS = {"zscaler", "zscaler (insecure)"}
_ZSCALER = ("Confirm whether this tunnel is encrypted and what traffic it carries; an unencrypted tunnel "
            "over the internet can be read today, with no quantum computer needed. If it must be "
            "encrypted, move it to a preset or custom policy that encrypts, which by itself is still "
            "not quantum resistant.")
_NOT_PQC = "WPA3 is not PQC; it improves classical Wi-Fi security only."


@dataclass
class PqcRow:
    row_id: str
    org: str
    scope: str  # human-readable location; ids belong in row_id only
    crypto_use: str
    current: str
    bucket: str
    hndl_exposure: str
    action: str
    source: str


def assess_pqc(
    org: dict, peers: Fetch, ssids_by_network: dict[str, Fetch], devices: Fetch,
    has_auto_vpn: bool, cfg: Config, now: datetime, network_names: dict[str, str] | None = None,
) -> list[PqcRow]:
    """PQC readiness rows for one organization.

    `ssids_by_network` is keyed by network id; `network_names` maps those ids to display names.
    `has_auto_vpn` must be a bool; anything else is reported as Not assessed.
    """
    rows: list[PqcRow] = []
    emitted: set[str] = set()

    def add(scope_id, scope, crypto_use, current, bucket, exposure, action, source):
        key, n = scope_id, 1
        while (row_id := make_row_id(str(org["id"]), key, f"pqc:{crypto_use}")) in emitted:
            n += 1
            key = f"{scope_id}:{n}"
        emitted.add(row_id)
        rows.append(PqcRow(row_id, org["name"], scope, crypto_use, current, bucket, exposure,
                           action, source))

    _peers(add, peers)
    _auto_vpn(add, has_auto_vpn)
    for network_id, ssids in ssids_by_network.items():
        _ssids(add, network_id, (network_names or {}).get(network_id) or f"Network {network_id}", ssids)
    _hardware(add, devices, cfg, now)
    _unseen(add)
    return rows


def _peers(add, fetch: Fetch):
    use = "Third-party IPsec VPN"
    listed = fetch.data.get("peers") if fetch.ok and isinstance(fetch.data, dict) else None
    if not isinstance(listed, list) or not all(isinstance(p, dict) for p in listed):
        why = (f"could not read third-party VPN peers: {fetch.error}" if not fetch.ok
               else "third-party VPN peers were not returned")
        add("org", "Organization", use, why, NOT_ASSESSED, HIGH,
            "Restore read access and rerun, or record each tunnel's IKE settings by hand. " + _CLASSICAL,
            _PEER_SOURCE)
        return

    for peer in listed:
        key = str(peer.get("peerId") or peer.get("name") or peer.get("publicIp") or "unidentified")
        label = peer.get("name") or peer.get("publicIp") or "(unnamed peer)"
        current, bucket, action = _peer(peer)
        add(f"peer:{key}", f"Third-party peer {label}", use, current, bucket, HIGH, action, _PEER_SOURCE)


def _peer(peer: dict) -> tuple[str, str, str]:
    version = str(peer.get("ikeVersion"))
    parts = [f"IKEv{version}" if version in ("1", "2") else "IKE version not returned"]
    preset = peer.get("ipsecPoliciesPreset")
    unverified = bool(preset) and not (isinstance(preset, str) and preset in PRESET_POLICIES)

    # Meraki ignores ipsecPolicies when a preset is set, so with an unpublished preset the returned
    # algorithms are neither shown nor assessed; only the IKE version can be judged.
    assessable = {k: v for k, v in peer.items() if k != "ipsecPolicies"} if unverified else peer
    status, _, reason = _peer_crypto(assessable)

    null_preset = unverified and isinstance(preset, str) and preset.strip().lower() in _NULL_PRESETS
    if null_preset:
        parts.append(f"policy preset {preset}; Meraki documents null encryption (no encryption) for this "
                     "preset, so this tunnel may be unencrypted; not verified")
    elif unverified:
        name = f" {preset}" if isinstance(preset, str) else ""
        parts.append(f"policy preset{name}; the algorithms in use are not published by Meraki and were not verified")
    else:
        policy = resolve_peer_policy(peer) or {}
        for phase, _, fields in _PHASES:
            shown = [f"{label} {'/'.join(policy[k])}" for k, label, *_ in fields if k in policy]
            if shown:
                parts.append(f"{phase}: {', '.join(shown)}")
        if not policy:
            parts.append("no IPsec algorithms were returned")
    current = "; ".join(parts)

    if null_preset:
        if status is Status.FAIL:
            return current, FIX, f"Fix the {reason}. Move to IKEv2. {_ZSCALER}"
        return current, MANUAL, _ZSCALER
    if status is Status.FAIL:
        steps = [f"Fix the {reason}. Move to IKEv2, AES-256 and the strongest hash and DH group both ends offer."]
        if unverified:
            steps.append("Confirm the preset's algorithms in Dashboard.")
        return current, FIX, " ".join(steps + [_CLASSICAL, _PEER_VENDOR])
    if status is Status.PASS:
        return current, VENDOR, ("No weak classical setting was found, but this key exchange is "
                                 "not quantum resistant. " + _PEER_VENDOR)
    why = ("read the preset's algorithms in Dashboard or replace the preset with a custom policy"
           if unverified else reason)
    return current, NOT_ASSESSED, f"Complete the assessment: {why}. {_CLASSICAL} {_PEER_VENDOR}"


def _auto_vpn(add, has_auto_vpn):
    source = _cite(*_NIST, _CISCO_WAN, _MX_DEPRECATION, _IOS_XE_AUTO_VPN)
    if has_auto_vpn is True:
        add("org", "Organization", "Auto VPN",
            "Auto VPN in use; its key exchange is managed by Meraki and not returned by the API",
            VENDOR, HIGH,
            "Treat MX Auto VPN as not quantum resistant until verified otherwise. Cisco's blog of "
            "2026-12-09 lists ML-KEM (FIPS 203) for AutoVPN in MX OS 27.1, on a when-and-if-available "
            "basis, and Meraki gives the MX 27.1 timeframe as early 2027. The Meraki page documenting ML-KEM "
            "for IOS XE secure routers does not describe MX appliances. Confirm that every MX model here can run "
            "27.1 and how to verify that tunnels negotiate ML-KEM. " + _TRACK, source)
    elif has_auto_vpn is not False:
        add("org", "Organization", "Auto VPN", "whether Auto VPN is in use could not be determined",
            NOT_ASSESSED, HIGH, "Check site-to-site VPN mode on each MX network and rerun.", source)


def _ssids(add, network_id: str, network: str, fetch: Fetch):
    use = "Wireless SSID"
    source = _cite(*_NIST)
    problem = _list_problem(fetch, "SSIDs")
    if problem is None and any(type(s.get("number")) is not int for s in fetch.data):
        problem = Status.NOT_ASSESSED, "number was not returned for an SSID", ""
    if problem:
        add(network_id, network, use, problem[1], NOT_ASSESSED, LOWER,
            f"Restore read access and rerun, or check the SSIDs in Dashboard. {_NOT_PQC}", source)
        return

    for ssid in fetch.data:
        state = ssid.get("enabled")
        if state is False:
            continue
        name = ssid.get("name") or f"SSID {ssid['number']}"
        if state is True:
            status, current, reason = _ssid_security(ssid)
            bucket, action = _ssid_action(ssid, status, reason)
        else:
            current = "enabled was not returned for this SSID"
            bucket, action = NOT_ASSESSED, "Check this SSID in Dashboard."
        add(f"{network_id}:ssid:{ssid['number']}", f"{network} / {name}", use, current, bucket, LOWER,
            f"{action} {_NOT_PQC}", source)


def _ssid_action(ssid: dict, status: Status, reason: str) -> tuple[str, str]:
    if status is Status.NOT_ASSESSED:
        return NOT_ASSESSED, "Check this SSID's security mode in Dashboard."
    if status is Status.MANUAL:
        if ssid.get("authMode") == "open-enhanced":
            return MANUAL, "Confirm this is a guest network and record what its clients support."
        return FIX, "Move to WPA3 where clients allow, or document this as an isolated guest network."
    if status is Status.PASS:
        if _wpa_mode(ssid) == "wpa3 transition mode":
            return FIX, "Move to WPA3 only once all clients support it; transition mode still admits WPA2."
        return VENDOR, "No configuration change identified. Track vendor support for post-quantum Wi-Fi security."
    return FIX, f"{reason}. Move to WPA3 where clients allow."


def _hardware(add, fetch: Fetch, cfg: Config, now: datetime):
    use = "Hardware lifecycle"
    source = _cite(*_NIST)
    problem = _list_problem(fetch, "device inventory")
    if problem:
        add("org", "Organization", use, problem[1], NOT_ASSESSED, HIGH,
            "Restore read access and rerun; end-of-support hardware can block a PQC migration.", source)
        return

    today = now.astimezone(timezone.utc).date()
    undated: list[str] = []
    for dev in fetch.data:
        model = dev.get("model") or "model not returned"
        label = dev.get("name") or dev.get("serial") or "(unnamed device)"
        key = f"device:{dev.get('serial') or dev.get('mac') or label}"
        exposure = LOWER if dev.get("productType") in ("switch", "wireless", "camera") else HIGH
        eox = dev.get("eox") if isinstance(dev.get("eox"), dict) else {}
        raw = eox.get("endOfSupportAt")
        if not raw:
            if eox.get("status") != "endOfSupport":
                undated.append(str(model))
                continue
            state = "Meraki reports the model as past end of support"
        else:
            support = _parse_date(raw)
            if support is None:
                add(key, label, use, f"model {model}; endOfSupportAt could not be parsed", NOT_ASSESSED,
                    exposure, "Check this model's end-of-support date by hand.", source)
                continue
            days = (support - today).days
            if days > cfg.eos_warning_days:
                continue
            state = f"support ended {support}" if days < 0 else f"support ends {support}"
        add(key, label, use, f"model {model}; {state}", HARDWARE, exposure,
            "Plan replacement as a PQC migration blocker: do not assume post-quantum support will be "
            "delivered for hardware at or near end of support. A replacement is not quantum resistant "
            "by itself; confirm its PQC support with Cisco.", source)

    if undated:
        add("org", "Organization", use,
            f"no end-of-support date returned for {len(undated)} device(s); models: "
            + ", ".join(sorted(set(undated))), NOT_ASSESSED, HIGH,
            "Check these models against Meraki's end-of-life list; no date is not evidence of support.",
            source)


def _unseen(add):
    add("org", "Organization", "Dashboard TLS",
        "TLS between devices, browsers, API clients and the Meraki cloud; key exchange not returned by the API",
        VENDOR, HIGH,
        "Ask Cisco which Dashboard, API and device-to-cloud connections negotiate ML-KEM (FIPS 203) and "
        "by when. " + _TRACK, _cite(*_NIST))
    add("org", "Organization", "Client VPN policy",
        "IKE and IPsec or L2TP proposals for Client VPN are not assessed from the API", MANUAL, HIGH,
        "Record the proposals clients negotiate and remove legacy algorithms before the MX 27.1 change "
        "(Meraki targets early 2027). " + _CLASSICAL + " " + _TRACK,
        _cite(*_NIST, _MX_DEPRECATION, _IOS_XE_AUTO_VPN))
    add("org", "Organization", "RADIUS transport",
        "the cryptography actually protecting RADIUS traffic, end to end, is not verified by the API",
        MANUAL, LOWER,
        "Confirm whether RADIUS runs over TLS (RadSec) or plain UDP, and what the server negotiates. "
        "RadSec with classical TLS key exchange is not quantum resistant.", _cite(*_NIST))
    add("org", "Organization", "Certificates",
        "certificate algorithms and key sizes (EAP servers, RadSec, VPN, web) are not returned by the audit's API calls",
        MANUAL, LOWER,
        "Inventory certificates and their signature algorithms and ask each issuer for an ML-DSA "
        "(FIPS 204) or SLH-DSA (FIPS 205) migration path. A larger RSA or ECC key is not quantum resistant.",
        _cite(*_NIST, *_SIGNATURES))
