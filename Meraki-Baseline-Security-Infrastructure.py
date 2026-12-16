"""Meraki baseline assessment for the Dashboard (portal), switches, APs and cameras.

Companion to Meraki-Baseline-Security.py (MX appliances). Reads
api_keys_org_ids.txt (one "api_key,numeric_org_id" per line) and prints one
table per area: Portal, Switches, Wireless, Cameras.
"""
import time
from datetime import datetime, timezone

import requests
from prettytable import PrettyTable

BASE_URL = 'https://api.meraki.com/api/v1'
INACTIVE_ADMIN_DAYS = 90
SESSION = requests.Session()


def api_get(path_or_url, api_key, params=None):
    """GET with 429 backoff. Returns (status_code, json_or_None)."""
    url = path_or_url if path_or_url.startswith('http') else BASE_URL + path_or_url
    for _ in range(6):
        resp = SESSION.get(url, headers={'X-Cisco-Meraki-API-Key': api_key}, params=params)
        if resp.status_code == 429:
            time.sleep(int(resp.headers.get('Retry-After', 1)) + 1)
            continue
        try:
            data = resp.json()
        except ValueError:
            data = None
        return resp.status_code, data, resp
    return 429, None, resp


def get_json(path, api_key, params=None):
    """Return parsed JSON on success, None on any error (feature unsupported etc.)."""
    status, data, _ = api_get(path, api_key, params)
    return data if status == 200 else None


def get_all(path, api_key, params=None):
    """GET a list endpoint and follow Link-header pagination."""
    results = []
    url = path
    while url:
        status, data, resp = api_get(url, api_key, params)
        params = None  # next-page URL already carries the query string
        if status != 200 or data is None:
            print(f"Warning: {url} returned HTTP {status}")
            break
        results.extend(data if isinstance(data, list) else [data])
        url = resp.links.get('next', {}).get('url')
    return results


def fmt_date(value):
    return value[:10] if value else 'N/A'


def yn(value):
    if value is None:
        return 'N/A'
    return 'yes' if value else 'NO'


def make_table(headers, left=()):
    table = PrettyTable()
    table.field_names = headers
    for h in headers:
        table.align[h] = 'l'
    return table


def eox_text(devices):
    texts = sorted({'Sale ' + fmt_date(d['eox'].get('endOfSaleAt')) +
                    ' / Support ' + fmt_date(d['eox'].get('endOfSupportAt'))
                    for d in devices if d.get('eox')})
    return '; '.join(texts) if texts else 'N/A'


def models_text(devices):
    counts = {}
    for d in devices:
        counts[d.get('model', '?')] = counts.get(d.get('model', '?'), 0) + 1
    return ', '.join(f"{m} x{n}" for m, n in sorted(counts.items())) or 'N/A'


def firmware_text(fw_settings, product):
    """Current firmware short name and release type for a product, from firmwareUpgrades."""
    if not fw_settings:
        return 'N/A'
    prod = (fw_settings.get('products') or {}).get(product)
    if not prod or not prod.get('currentVersion'):
        return 'N/A'
    cur = prod['currentVersion']
    return f"{cur.get('shortName', '?')} ({cur.get('releaseType', '?')})"


def subscription_info(subs, product_type):
    """Earliest end date among active subscriptions covering a product type."""
    ends = [s['endDate'] for s in subs
            if s.get('status') == 'active' and product_type in s.get('productTypes', []) and s.get('endDate')]
    return min(ends) if ends else None


def assess_portal(org_name, org_id, api_key, table):
    """Org-level Dashboard (portal) settings: login security, SSO, SNMP, admins."""
    login = get_json(f"/organizations/{org_id}/loginSecurity", api_key) or {}
    saml = get_json(f"/organizations/{org_id}/saml", api_key) or {}
    snmp = get_json(f"/organizations/{org_id}/snmp", api_key) or {}
    org = get_json(f"/organizations/{org_id}", api_key) or {}
    admins = get_all(f"/organizations/{org_id}/admins", api_key)

    now = datetime.now(timezone.utc)
    no_mfa, inactive, api_keys, full = [], [], 0, 0
    for a in admins:
        if a.get('orgAccess') == 'full':
            full += 1
        if a.get('hasApiKey'):
            api_keys += 1
        if not a.get('twoFactorAuthEnabled') and a.get('authenticationMethod') != 'Cisco SecureX Sign-On':
            no_mfa.append(a.get('name', '?'))
        last = a.get('lastActive')
        if last:
            age = (now - datetime.fromisoformat(last.replace('Z', '+00:00'))).days
            if age > INACTIVE_ADMIN_DAYS:
                inactive.append(a.get('name', '?'))
        else:
            inactive.append(a.get('name', '?'))

    snmp_state = []
    if snmp.get('v2cEnabled'):
        snmp_state.append('v2c ON')
    if snmp.get('v3Enabled'):
        snmp_state.append('v3')
    table.add_row([
        org_name,
        yn(login.get('enforceTwoFactorAuth')),
        yn(login.get('enforceStrongPasswords')),
        login.get('minimumPasswordLength', 'N/A'),
        login.get('passwordExpirationDays') if login.get('enforcePasswordExpiration') else 'NO',
        login.get('accountLockoutAttempts') if login.get('enforceAccountLockout') else 'NO',
        login.get('idleTimeoutMinutes') if login.get('enforceIdleTimeout') else 'NO',
        yn(saml.get('enabled')),
        ', '.join(snmp_state) or 'off',
        yn((org.get('api') or {}).get('enabled')),
        f"{len(admins)} ({full} full)",
        f"{len(no_mfa)}" + (f": {', '.join(no_mfa[:5])}" if no_mfa else ''),
        f"{len(inactive)} (>{INACTIVE_ADMIN_DAYS}d)",
        api_keys,
    ])


def is_single_vlan(allowed):
    """True when a trunk's allowedVlans is exactly one VLAN id (no list, no range, not 'all')."""
    return str(allowed).strip().isdigit()


def multi_mac_ports(clients, access_ports_by_serial):
    """Count access ports that saw more than one wired client MAC. Returns (ports, max macs)."""
    macs = {}
    for c in clients:
        serial, port = c.get('recentDeviceSerial'), str(c.get('switchport') or '')
        if c.get('recentDeviceConnection') == 'Wired' and port in access_ports_by_serial.get(serial, set()):
            macs.setdefault((serial, port), set()).add(c.get('mac'))
    counts = [len(v) for v in macs.values() if len(v) > 1]
    return len(counts), max(counts, default=0)


def port_stats(ports):
    """Summarize switch ports (enabled only) for STP, VLAN tagging and 802.1X checks."""
    access = [p for p in ports if p.get('enabled') and p.get('type') == 'access']
    trunks = [p for p in ports if p.get('enabled') and p.get('type') == 'trunk']
    return {
        'access': len(access),
        'trunks': len(trunks),
        'no_bpdu': sum(1 for p in access if p.get('stpGuard') != 'BPDU guard'),
        'trunk_single': sum(1 for p in trunks if is_single_vlan(p.get('allowedVlans'))),
        'trunk_all': sum(1 for p in trunks if str(p.get('allowedVlans', '')).lower() == 'all'),
        'trunk_native1': sum(1 for p in trunks if p.get('vlan') == 1),
        'access_vlan1': sum(1 for p in access if p.get('vlan') == 1),
        'access_auth': sum(1 for p in access if p.get('accessPolicyType', 'Open') != 'Open'),
    }


def peer_findings(peer):
    """Weak-crypto findings for one third-party IPsec peer. Empty list means none found."""
    pol = peer.get('ipsecPolicies') or {}
    out = []
    if str(peer.get('ikeVersion')) == '1':
        out.append('IKEv1')
    for key, label in (('ikeCipherAlgo', 'IKE'), ('childCipherAlgo', 'child')):
        if any(c in ('des', '3des', 'aes128') for c in pol.get(key, [])):
            out.append(f"{label} cipher<=128/3DES")
    for key, label in (('ikeAuthAlgo', 'IKE'), ('childAuthAlgo', 'child')):
        if any(a in ('md5', 'sha1') for a in pol.get(key, [])):
            out.append(f"{label} auth MD5/SHA1")
    if any(g in ('group1', 'group2', 'group5') for g in pol.get('ikeDiffieHellmanGroup', [])):
        out.append('IKE DH<14')
    if 'disabled' in pol.get('childPfsGroup', []):
        out.append('PFS off')
    return out


def admin_scope(admin, net_names):
    """Describe where an admin has access: whole org, or the networks and tags they are limited to."""
    if admin.get('orgAccess') != 'none':
        return 'Organization'
    parts = [f"{net_names.get(n.get('id'), n.get('id'))} ({n.get('access')})" for n in admin.get('networks', [])]
    parts += [f"tag {t.get('tag')} ({t.get('access')})" for t in admin.get('tags', [])]
    if not parts:
        return 'No access granted'
    shown = ', '.join(parts[:3])
    return shown + (f" +{len(parts) - 3} more" if len(parts) > 3 else '')


def assess_admin_accounts(org_name, org_id, api_key, table, admins=None, networks=None):
    """List admins without 2FA or inactive, with role, scope and last activity."""
    admins = admins if admins is not None else get_all(f"/organizations/{org_id}/admins", api_key)
    networks = networks if networks is not None else get_all(f"/organizations/{org_id}/networks", api_key, {'perPage': 1000})
    net_names = {n['id']: n['name'] for n in networks}
    now = datetime.now(timezone.utc)
    for a in sorted(admins, key=lambda x: x.get('name', '')):
        reasons = []
        if not a.get('twoFactorAuthEnabled') and a.get('authenticationMethod') != 'Cisco SecureX Sign-On':
            reasons.append('No 2FA')
        last = a.get('lastActive')
        if last:
            age = (now - datetime.fromisoformat(last.replace('Z', '+00:00'))).days
            if age > INACTIVE_ADMIN_DAYS:
                reasons.append(f"Inactive {age} days")
        else:
            reasons.append('Never active')
        if not reasons:
            continue
        table.add_row([org_name, a.get('name', '?'), a.get('email', '?'), a.get('orgAccess', '?'),
                       admin_scope(a, net_names), a.get('authenticationMethod', '?'), fmt_date(last),
                       yn(a.get('hasApiKey')) if a.get('hasApiKey') else 'no', a.get('accountStatus', '?'),
                       ', '.join(reasons)])


def ssid_summary(ssids):
    """Return (enabled count, open count, weak-encryption count, summary text)."""
    enabled = [s for s in ssids if s.get('enabled')]
    open_ssids = [s['name'] for s in enabled if s.get('authMode') == 'open']
    weak = [s['name'] for s in enabled
            if s.get('authMode') in ('psk', 'open-with-radius', '8021x-radius', '8021x-meraki', '8021x-localradius')
            and s.get('encryptionMode') == 'wpa'
            and s.get('wpaEncryptionMode') in ('WPA1 and WPA2', 'WPA1 only')]
    modes = sorted({f"{s.get('authMode')}/{s.get('wpaEncryptionMode', s.get('encryptionMode', '-'))}" for s in enabled})
    return len(enabled), open_ssids, weak, '; '.join(modes) or 'none'


# Client VPN settings have no Dashboard API endpoint. Check each MX network by hand:
# Dashboard > Security & SD-WAN > Client VPN.
MANUAL_CHECKS = [
    "Client VPN: enabled only on networks that need it (CIS 4.8)",
    "Client VPN: authentication type is Active Directory or RADIUS with MFA, not Meraki cloud accounts (CIS 6.4, 12.6)",
    "Client VPN: AD/RADIUS server reachable, uses LDAPS or RADSEC where offered, and no shared secrets reused (CIS 3.10)",
    "Client VPN: IPsec/Cisco Secure Client policy uses no legacy L2TP or weak ciphers (CIS 3.10)",
    "Client VPN: DNS servers and client subnet are set and the subnet is not overlapping with LAN (CIS 12.2)",
    "Client VPN: group policy or firewall rules restrict VPN users to required resources only (CIS 13.4)",
    "Client VPN: logs go to syslog and VPN login failures raise an alert (CIS 8.2, 8.11)",
    "Third-party IPsec: pre-shared keys are strong and unique per peer (the API masks them) (CIS 3.10)",
]


def main():
    with open('api_keys_org_ids.txt', 'r') as f:
        lines = [ln for ln in f.read().splitlines() if ln.strip()]

    # CIS Controls v8 safeguard tags are in the headers. They are a best-fit mapping, not an official one.
    portal_t = make_table(["Organization", "2FA Enforced (CIS 6.5)", "Strong Pwd (CIS 5.2)", "Min Len (CIS 5.2)",
                           "Pwd Expiry days (CIS 5.2)", "Lockout attempts (CIS 4.10)", "Idle Timeout min (CIS 4.3)",
                           "SAML SSO (CIS 6.7)", "SNMP (CIS 12.6)", "API Enabled (CIS 4.8)",
                           "Admins (CIS 5.4/6.8)", "Admins w/o 2FA (CIS 6.5)", "Inactive Admins (CIS 5.3)",
                           "Admins w/ API Key (CIS 5.4)"])
    admin_t = make_table(["Organization", "Admin", "Username", "Role", "Scope", "Sign-in Method", "Last Active",
                          "API Key", "Status", "Reason (CIS 6.5 / 5.3)"])
    sw_life_t = make_table(["Organization", "Network", "Model(s)", "Subscription End", "EOS / EOL (CIS 12.1)",
                            "Firmware (CIS 12.1)", "Syslog (CIS 8.2/8.9)"])
    sw_cfg_t = make_table(["Network",
                           "RSTP (CIS 12.2)", "Bridge Priority Set (CIS 12.2)", "Access Ports w/o BPDU Guard (CIS 12.2)",
                           "Trunks Allowing All VLANs (CIS 12.2)", "Trunks w/ Single VLAN (CIS 12.2)",
                           "Trunks Native VLAN 1 (CIS 12.2)",
                           "Access Ports on VLAN 1 (CIS 12.2)",
                           "Access Ports w/ >1 MAC, 24h (CIS 1.2)", "Max MACs on One Port",
                           "802.1X Policies (CIS 12.6/13.9)", "Access Ports w/ Auth (CIS 13.9)",
                           "DHCP Server Policy (CIS 4.2)", "ARP Inspection (CIS 4.2)",
                           "LACP Groups (CIS 12.2)", "QoS Rules (no v8 safeguard)"])
    wifi_t = make_table(["Organization", "Network", "Model(s)", "Subscription End", "EOS / EOL (CIS 12.1)",
                         "Firmware (CIS 12.1)", "Enabled SSIDs", "Open SSIDs (CIS 3.10/12.6)",
                         "WPA1 SSIDs (CIS 3.10/12.6)", "Auth / Encryption (CIS 12.6)"])
    vpn_t = make_table(["Organization", "Network", "Auto VPN Mode (CIS 12.2)", "Hubs", "Subnets in VPN",
                        "NAT Traversal", "Unreachable Auto VPN Peers (CIS 12.2)",
                        "Client VPN Users, Meraki cloud auth (CIS 6.4)", "Never-Expiring Client VPN Users (CIS 5.3)"])
    peer_t = make_table(["Organization", "Third-Party IPsec Peer", "IKE (CIS 3.10)", "Weak Crypto Findings (CIS 3.10)",
                         "IKE Cipher/Auth/DH", "Child Cipher/Auth", "Remote Subnets (CIS 13.4)", "Route-Based"])
    vpn_fw_t = make_table(["Organization", "VPN Firewall Rules (CIS 13.4)", "Default Rule", "Any-to-Any Allow Rules",
                           "Rules Logging to Syslog (CIS 8.2)"])
    cam_t = make_table(["Organization", "Network", "Model(s)", "Subscription End", "EOS / EOL (CIS 7.3)",
                        "Firmware (CIS 7.3)", "Cameras", "RTSP Enabled (CIS 4.8)"])

    for line in lines:
        api_key, org_id = [p.strip() for p in line.split(',')]

        org = get_json(f"/organizations/{org_id}", api_key)
        if org is None:
            print(f"Skipping org '{org_id}': cannot read it. Check the API key and numeric org ID.")
            continue
        org_name = org['name']
        print(f"Assessing {org_name} ...")

        assess_portal(org_name, org_id, api_key, portal_t)
        assess_admin_accounts(org_name, org_id, api_key, admin_t)

        networks = get_all(f"/organizations/{org_id}/networks", api_key, {'perPage': 1000})
        inventory = get_all(f"/organizations/{org_id}/inventory/devices", api_key,
                            {'productTypes[]': ['switch', 'wireless', 'camera'], 'perPage': 1000})
        subs = get_all("/administered/licensing/subscription/subscriptions", api_key,
                       {'organizationIds[]': org_id})

        devices = {}  # (networkId, productType) -> [device]
        for dev in inventory:
            if dev.get('networkId'):
                devices.setdefault((dev['networkId'], dev['productType']), []).append(dev)

        ports_by_network = {}
        access_ports_by_serial = {}
        for sw in get_all(f"/organizations/{org_id}/switch/ports/bySwitch", api_key, {'perPage': 50}):
            nid = (sw.get('network') or {}).get('id')
            ports_by_network.setdefault(nid, []).extend(sw.get('ports', []))
            access_ports_by_serial[sw.get('serial')] = {
                str(pt['portId']) for pt in sw.get('ports', []) if pt.get('enabled') and pt.get('type') == 'access'}

        # VPN: org-level third-party peers, VPN firewall, Auto VPN statuses
        peers = (get_json(f"/organizations/{org_id}/appliance/vpn/thirdPartyVPNPeers", api_key) or {}).get('peers', [])
        for peer in sorted(peers, key=lambda x: x.get('name', '')):
            pol = peer.get('ipsecPolicies') or {}
            findings = peer_findings(peer)
            peer_t.add_row([
                org_name, peer.get('name', '?'), peer.get('ikeVersion', '?'),
                ', '.join(findings) or 'None',
                f"{'/'.join(pol.get('ikeCipherAlgo', []))} {'/'.join(pol.get('ikeAuthAlgo', []))} "
                f"{'/'.join(pol.get('ikeDiffieHellmanGroup', []))}",
                f"{'/'.join(pol.get('childCipherAlgo', []))} {'/'.join(pol.get('childAuthAlgo', []))}",
                ', '.join(peer.get('privateSubnets', [])),
                yn(peer.get('isRouteBased')),
            ])
        vfw = (get_json(f"/organizations/{org_id}/appliance/vpn/vpnFirewallRules", api_key) or {}).get('rules', [])
        any_any = [r for r in vfw if r.get('policy') == 'allow' and r.get('srcCidr') == 'Any'
                   and r.get('destCidr') == 'Any' and r.get('destPort') == 'Any']
        vpn_fw_t.add_row([org_name, len(vfw),
                          vfw[-1].get('policy', 'N/A') if vfw else 'N/A', len(any_any),
                          sum(1 for r in vfw if r.get('syslogEnabled'))])
        vpn_status = {st.get('networkId'): st for st in
                      get_all(f"/organizations/{org_id}/appliance/vpn/statuses", api_key, {'perPage': 100})}

        for net in sorted(networks, key=lambda n: n['name']):
            if 'appliance' not in net.get('productTypes', []):
                continue
            s2s = get_json(f"/networks/{net['id']}/appliance/vpn/siteToSiteVpn", api_key) or {}
            subnets = s2s.get('subnets', [])
            down = [pr for pr in (vpn_status.get(net['id']) or {}).get('merakiVpnPeers', [])
                    if pr.get('reachability') != 'reachable']
            auth_users = get_json(f"/networks/{net['id']}/merakiAuthUsers", api_key)
            vpn_users = [u for u in auth_users or [] if u.get('accountType') == 'Client VPN']
            never = sum(1 for u in vpn_users
                        if any(a.get('expiresAt') == 'Never' for a in u.get('authorizations', [])))
            vpn_t.add_row([
                org_name, net['name'], s2s.get('mode', 'N/A'), len(s2s.get('hubs', [])),
                f"{sum(1 for x in subnets if x.get('useVpn'))} of {len(subnets)}",
                (s2s.get('natTraversal') or {}).get('mode', 'N/A'),
                len(down),
                len(vpn_users) if auth_users is not None else 'N/A',
                never if auth_users is not None else 'N/A',
            ])

        sub_end = {pt: fmt_date(subscription_info(subs, pt)) for pt in ('switch', 'wireless', 'camera')}

        for net in sorted(networks, key=lambda n: n['name']):
            nid, ptypes = net['id'], net.get('productTypes', [])
            sw_devs = devices.get((nid, 'switch'), [])
            wl_devs = devices.get((nid, 'wireless'), [])
            cam_devs = devices.get((nid, 'camera'), [])
            if not (sw_devs or wl_devs or cam_devs):
                continue

            fw = get_json(f"/networks/{nid}/firmwareUpgrades", api_key)

            if sw_devs:
                stp = get_json(f"/networks/{nid}/switch/stp", api_key) or {}
                dhcp = get_json(f"/networks/{nid}/switch/dhcpServerPolicy", api_key) or {}
                syslog = get_json(f"/networks/{nid}/syslogServers", api_key) or {}
                lags = get_json(f"/networks/{nid}/switch/linkAggregations", api_key)
                qos = get_json(f"/networks/{nid}/switch/qosRules", api_key)
                policies = get_json(f"/networks/{nid}/switch/accessPolicies", api_key)
                ps = port_stats(ports_by_network.get(nid, []))
                clients = get_all(f"/networks/{nid}/clients", api_key, {'perPage': 1000, 'timespan': 86400})
                multi_ports, multi_max = multi_mac_ports(clients, access_ports_by_serial)

                sw_life_t.add_row([
                    org_name, net['name'], models_text(sw_devs), sub_end['switch'], eox_text(sw_devs),
                    firmware_text(fw, 'switch'),
                    yn(bool(syslog.get('servers'))) if syslog else 'N/A',
                ])
                dhcp_policy = dhcp.get('defaultPolicy', 'N/A')
                if dhcp_policy == 'allow' and not dhcp.get('allowedServers') and not dhcp.get('blockedServers'):
                    dhcp_policy = 'allow (no snooping)'
                sw_cfg_t.add_row([
                    net['name'],
                    yn(stp.get('rstpEnabled')),
                    yn(bool(stp.get('stpBridgePriority'))) if stp else 'N/A',
                    f"{ps['no_bpdu']} of {ps['access']}",
                    f"{ps['trunk_all']} of {ps['trunks']}",
                    f"{ps['trunk_single']} of {ps['trunks']}",
                    f"{ps['trunk_native1']} of {ps['trunks']}",
                    f"{ps['access_vlan1']} of {ps['access']}",
                    f"{multi_ports} of {ps['access']}",
                    multi_max,
                    len(policies) if isinstance(policies, list) else 'N/A',
                    f"{ps['access_auth']} of {ps['access']}",
                    dhcp_policy,
                    yn((dhcp.get('arpInspection') or {}).get('enabled')) if dhcp else 'N/A',
                    len(lags) if isinstance(lags, list) else 'N/A',
                    len(qos) if isinstance(qos, list) else 'N/A',
                ])

            if wl_devs:
                ssids = get_json(f"/networks/{nid}/wireless/ssids", api_key) or []
                n_enabled, open_names, weak_names, modes = ssid_summary(ssids)
                wifi_t.add_row([
                    org_name, net['name'], models_text(wl_devs), sub_end['wireless'], eox_text(wl_devs),
                    firmware_text(fw, 'wireless'),
                    n_enabled,
                    ', '.join(open_names) or 'None',
                    ', '.join(weak_names) or 'None',
                    modes,
                ])

            if cam_devs:
                rtsp_on = 0
                for cam in cam_devs:
                    video = get_json(f"/devices/{cam['serial']}/camera/video/settings", api_key) or {}
                    if video.get('externalRtspEnabled'):
                        rtsp_on += 1
                cam_t.add_row([
                    org_name, net['name'], models_text(cam_devs), sub_end['camera'], eox_text(cam_devs),
                    firmware_text(fw, 'camera'),
                    len(cam_devs),
                    f"{rtsp_on} of {len(cam_devs)}",
                ])

    for title, tbl in (("PORTAL (Dashboard org settings)", portal_t),
                       ("PORTAL - ADMIN ACCOUNTS", admin_t), ("SWITCHES - LIFECYCLE", sw_life_t),
                       ("SWITCHES - CONFIGURATION", sw_cfg_t),
                       ("WIRELESS (APs)", wifi_t),
                       ("VPN - AUTO VPN (site-to-site)", vpn_t), ("VPN - THIRD-PARTY IPSEC PEERS", peer_t),
                       ("VPN - ORG VPN FIREWALL", vpn_fw_t), ("CAMERAS", cam_t)):
        print(f"\n=== {title} ===")
        print(tbl)

    print("\n=== MANUAL CHECKS (not available through the Meraki API) ===")
    for item in MANUAL_CHECKS:
        print(f"[ ] {item}")


if __name__ == '__main__':
    main()
