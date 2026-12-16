# NIST CSF 2.0 and SP 800-53 Rev. 5 Moderate mapping for Cisco Meraki

The checks performed by `python3 -m meraki_audit`, with the NIST CSF 2.0 subcategories (NIST CSWP 29) and
NIST SP 800-53 Rev. 5 controls each one is mapped to. The tables are taken from `CATALOG` in
[`meraki_audit/catalog.py`](meraki_audit/catalog.py), which is the source of truth and also holds the
descriptions, NIST text excerpts and remediation actions.

How to read this:

- All mappings are best-fit.
- Only Moderate controls (SP 800-53B) that Meraki configuration can partly evidence are tested. This is not a full
  800-53 assessment, and a passed check does not show that a control is fully implemented.
- Governance checks are `Manual` interview items. PM controls are not allocated to the Moderate baseline and are
  cited as reference only.
- Severity is the severity of the check when it fails. Some checks are informational or manual and do not produce a
  `Fail`.
- Post-quantum readiness is assessed separately, on the register's `PQC` sheet, and is not listed here.


## Org Settings

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| ORG-API-01 | Dashboard API access | Low | AC-6, AC-6(5), CM-7 | PR.AA-05 |
| ORG-IP-01 | Dashboard login IP ranges | Medium | AC-3, AC-17, CM-7 | PR.AA-05, PR.PS-01 |
| ORG-IP-02 | API key IP restrictions | High | AC-3, AC-17, CM-7 | PR.AA-05, PR.PS-01 |
| ORG-SNMP-01 | SNMP v2c | High | CM-7, SC-8 | PR.PS-01 |

## Admins & Authentication

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| ADM-2FA-01 | Two-factor authentication enforced | Critical | IA-2(1) | PR.AA-03 |
| ADM-2FA-02 | Administrator two-factor authentication | Critical | IA-2(1) | PR.AA-03 |
| ADM-ACCT-01 | Inactive administrator | High | AC-2, AC-2(3) | PR.AA-01 |
| ADM-ACCT-02 | Full-access administrators | Low | AC-6, AC-6(5), CM-7 | PR.AA-05 |
| ADM-API-01 | Administrators with API keys | Low | AC-6, AC-6(5), CM-7 | PR.AA-05 |
| ADM-LOCK-01 | Account lockout | High | AC-7 | PR.AA-03 |
| ADM-PWD-01 | Strong passwords enforced | High | IA-5(1) | PR.AA-01 |
| ADM-PWD-02 | Minimum password length | Medium | IA-5(1) | PR.AA-01 |
| ADM-PWD-03 | Password expiration | Low | IA-5(1) | PR.AA-01 |
| ADM-PWD-04 | Password reuse history | Low | IA-5(1) | PR.AA-01 |
| ADM-SESS-01 | Dashboard idle timeout | Medium | AC-12 | PR.AA-03 |
| ADM-SSO-01 | SAML single sign-on | Low | AC-2, IA-2 | PR.AA-03 |

## 802.1X & Network Access

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| NAC-RAD-01 | RADIUS over TLS (RadSec) | Medium | SC-8(1) | PR.DS-02 |
| NAC-RAD-02 | RADIUS accounting | Medium | AU-12 | PR.AA-03, PR.AA-05 |
| NAC-RAD-03 | RADIUS server redundancy | Low | IA-2, IA-3 | PR.AA-03 |
| NAC-WIFI-01 | SSID enterprise authentication | Medium | IA-2, AC-3, AC-18(1) | PR.AA-03, PR.AA-05 |
| NAC-WIRED-01 | Access policy on access ports | High | IA-3, AC-3 | PR.AA-05 |
| NAC-WIRED-02 | Access ports with more than one MAC | Low | IA-3, AC-3 | PR.AA-05 |

## Firewall & Threat Protection

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| MX-AMP-01 | MX anti-malware | High | SI-3 | DE.CM-09 |
| MX-IPS-01 | MX intrusion prevention | High | SI-4 | DE.CM-01 |
| MX-OUT-01 | MX outbound firewall deny by default | High | SC-7, SC-7(5) | PR.IR-01 |
| MX-PF-01 | MX port forwards open to any source | Critical | SC-7, SC-7(5), AC-4 | PR.IR-01 |
| MX-SPOOF-01 | MX IP source guard | Medium | SC-7 | PR.IR-01 |

## Switching

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| SW-ARP-01 | Dynamic ARP inspection | Medium | SC-7 | PR.IR-01 |
| SW-DHCP-01 | DHCP server policy | Medium | SC-7 | PR.IR-01 |
| SW-LACP-01 | LACP groups | Low | CM-6 | PR.PS-01 |
| SW-QOS-01 | QoS rules | Low | CM-6 | PR.PS-01 |
| SW-STP-01 | Rapid Spanning Tree | Medium | CM-6 | PR.PS-01 |
| SW-STP-02 | STP bridge priority | Low | CM-6 | PR.PS-01 |
| SW-STP-03 | BPDU guard on access ports | Medium | CM-6 | PR.PS-01 |
| SW-VLAN-01 | Access ports on VLAN 1 | Low | AC-4, SC-7 | PR.IR-01 |
| SW-VLAN-02 | Trunks with native VLAN 1 | Low | AC-4, SC-7 | PR.IR-01 |
| SW-VLAN-03 | Trunks allowing all VLANs | Low | AC-4, SC-7 | PR.IR-01 |
| SW-VLAN-04 | Trunks allowing a single VLAN | Low | AC-4, SC-7 | PR.IR-01 |

## Wireless

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| WL-ENC-01 | SSID encryption | High | AC-18, AC-18(1), SC-8(1) | PR.DS-02 |
| WL-SSID-01 | Enabled SSIDs | Low | AC-18, AC-18(1), SC-8(1) | PR.DS-02 |

## VPN

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| VPN-CLIENT-01 | Client VPN user expiration | High | AC-2, AC-2(3) | PR.AA-01 |
| VPN-CLIENT-02 | Client VPN: enabled only on networks that need it | Medium | AC-17, CM-7 | PR.PS-01 |
| VPN-CLIENT-03 | Client VPN: authentication type is Active Directory or RADIUS with MFA, not Meraki cloud accounts | High | IA-2(1), IA-2(2) | PR.AA-03 |
| VPN-CLIENT-04 | Client VPN: AD/RADIUS server reachable, uses LDAPS or RADSEC where offered, and no shared secrets reused | Medium | SC-8(1), IA-5 | PR.DS-02 |
| VPN-CLIENT-05 | Client VPN: IPsec/Cisco Secure Client policy uses no legacy L2TP or weak ciphers | High | AC-17(2), SC-13 | PR.DS-02 |
| VPN-CLIENT-06 | Client VPN: DNS servers and client subnet are set and the subnet is not overlapping with LAN | Low | CM-6, SC-7 | PR.IR-01 |
| VPN-CLIENT-07 | Client VPN: group policy or firewall rules restrict VPN users to required resources only | High | AC-4, AC-6 | PR.AA-05 |
| VPN-CLIENT-08 | Client VPN: logs go to syslog and VPN login failures raise an alert | Medium | AU-2, AU-6, SI-4(5) | PR.PS-04, DE.CM-09 |
| VPN-FW-01 | VPN firewall deny by default | High | SC-7, SC-7(5), AC-4 | PR.IR-01 |
| VPN-IPSEC-01 | Third-party IPsec cryptography | High | SC-8(1), SC-12, SC-13 | PR.DS-02 |
| VPN-IPSEC-02 | Third-party IPsec: pre-shared keys are strong and unique per peer (the API masks them) | High | IA-5, SC-12 | PR.DS-02 |
| VPN-S2S-01 | Site-to-site VPN configuration | Low | AC-17, AC-17(2) | PR.DS-02 |
| VPN-S2S-02 | Auto VPN peer reachability | Medium | AC-17, AC-17(2) | PR.DS-02 |

## Cameras

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| CAM-RTSP-01 | Camera external RTSP | High | CM-7, SC-8 | PR.DS-02 |
| CAM-RTSP-02 | Cameras with external RTSP | Low | CM-7, SC-8 | PR.DS-02 |

## Logging & Alerting

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| LOG-ALERT-01 | Alert recipients configured | Medium | AU-6, SI-4(5) | DE.CM-09 |
| LOG-CHG-01 | Change log review | Low | AU-6 | PR.PS-04 |
| LOG-SYSLOG-01 | Syslog server configured | High | AU-2, AU-12 | PR.PS-04 |
| LOG-VPN-01 | VPN firewall rule logging | Medium | AU-2, AU-9 | PR.PS-04 |

## Lifecycle & Patching

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| LC-EOS-01 | Hardware end of support | High | SA-22, CM-8 | ID.AM-01, ID.AM-08 |
| LC-EOS-02 | Hardware support ending within 12 months | Medium | SA-22, CM-8 | ID.AM-01, ID.AM-08 |
| LC-FW-01 | Firmware version | High | SI-2 | PR.PS-02 |
| LC-SUB-01 | Subscription end date | High | SA-22 | PR.PS-02 |

## Governance

| ID | Check | Severity | 800-53 Rev. 5 | CSF 2.0 |
|---|---|---|---|---|
| GV-OV-01 | Audit results are reviewed | Medium | CA-7 | GV.OV |
| GV-POL-01 | Security policy exists and is reviewed | Medium | PL-1, PL-2 | GV.PO |
| GV-RM-01 | Risk appetite and risk process | Medium | RA-3 | GV.RM |
| GV-ROLE-01 | Security roles and responsibilities | Medium | PL-2 | GV.RR |
| GV-SC-01 | Cisco and the MSP managed as suppliers | Medium | SA-4, SA-9 | GV.SC |
