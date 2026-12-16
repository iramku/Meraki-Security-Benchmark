"""Check catalog: framework mapping, severity and remediation text per check.

Mappings are best-fit. Control IDs were checked against the Moderate column of
the baseline tables in NIST SP 800-53B, and subcategory and category IDs against
NIST CSWP 29 (CSF 2.0), on 2026-12-16:

- https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53B.pdf
- https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf

The NIST text shown in the client report was taken on 2026-12-16 from NIST's machine-readable
releases of the two publications, not retyped:

- CSF 2.0 outcome text: NIST CPRT export of CSF 2.0 (CSWP 29),
  https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/csf_2_0_0/export/json?element=all
- 800-53 titles and statement excerpts: NIST OSCAL catalog, SP 800-53 Rev. 5 (release 5.2.0),
  https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json
  Organization-defined parameters are written as [Assignment: ...]; " ..." marks omitted text.
"""

from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class Check:
    id: str
    name: str
    controls: tuple[str, ...]
    csf: tuple[str, ...]
    severity: str  # Critical, High, Medium or Low
    remediation: str
    display_id: str = ""
    area: str = ""
    csf_text: dict = field(default_factory=dict)
    control_text: dict = field(default_factory=dict)
    description: str = ""  # plain language, for the client report


AREAS = (
    "Org Settings", "Admins & Authentication", "802.1X & Network Access", "Firewall & Threat Protection",
    "Switching", "Wireless", "VPN", "Cameras", "Logging & Alerting", "Lifecycle & Patching", "Governance",
)


_PORTAL = (
    Check(
        "two_factor_enforced", "Two-factor authentication enforced", ("IA-2(1)",), ("PR.AA-03",), "Critical",
        "Enable Organization > Settings > Authentication > Two-factor authentication, "
        "after confirming every administrator can enroll.",
    ),
    Check(
        "admin_2fa", "Administrator two-factor authentication", ("IA-2(1)",), ("PR.AA-03",), "Critical",
        "Have the administrator enroll in two-factor authentication, or remove the account. "
        "For SSO accounts, confirm MFA is enforced at the identity provider.",
    ),
    Check(
        "strong_passwords", "Strong passwords enforced", ("IA-5(1)",), ("PR.AA-01",), "High",
        "Enable strong password enforcement in the organization's login security settings.",
    ),
    Check(
        "password_length", "Minimum password length", ("IA-5(1)",), ("PR.AA-01",), "Medium",
        "Raise the minimum Dashboard password length to the organization-defined value (default 15).",
    ),
    Check(
        "password_expiry", "Password expiration", ("IA-5(1)",), ("PR.AA-01",), "Low",
        "For review only. NIST SP 800-63B advises against periodic forced password changes; "
        "require a change when there is evidence of compromise.",
    ),
    Check(
        "password_reuse", "Password reuse history", ("IA-5(1)",), ("PR.AA-01",), "Low",
        "Review the password reuse history against the organization's password policy.",
    ),
    Check(
        "lockout", "Account lockout", ("AC-7",), ("PR.AA-03",), "High",
        "Enable account lockout and set it to the organization-defined number of failed attempts (default 5 or fewer).",
    ),
    Check(
        "idle_timeout", "Dashboard idle timeout", ("AC-12",), ("PR.AA-03",), "Medium",
        "Enable the Dashboard idle timeout and set it to the organization-defined limit (default 15 minutes or less).",
    ),
    Check(
        "saml", "SAML single sign-on", ("AC-2", "IA-2"), ("PR.AA-03",), "Low",
        "For review. Consider SAML SSO so Dashboard access follows the identity provider's "
        "MFA and joiner/leaver process.",
    ),
    Check(
        "inactive_admin", "Inactive administrator", ("AC-2", "AC-2(3)"), ("PR.AA-01",), "High",
        "Confirm the account is still needed. Disable or remove it if not.",
    ),
    Check(
        "full_admin_count", "Full-access administrators", ("AC-6", "AC-6(5)", "CM-7"), ("PR.AA-05",), "Low",
        "Review who holds full organization access and reduce it to the roles that need it.",
    ),
    Check(
        "admin_api_keys", "Administrators with API keys", ("AC-6", "AC-6(5)", "CM-7"), ("PR.AA-05",), "Low",
        "Review each listed administrator's API key. Revoke keys that have no current owner or use.",
    ),
    Check(
        "api_enabled", "Dashboard API access", ("AC-6", "AC-6(5)", "CM-7"), ("PR.AA-05",), "Low",
        "Confirm API access is required. Disable it if nothing uses it.",
    ),
    Check(
        "snmp_v2c", "SNMP v2c", ("CM-7", "SC-8"), ("PR.PS-01",), "High",
        "Disable SNMP v2c. If SNMP monitoring is required, use v3 with authentication and privacy.",
    ),
    Check(
        "login_ip_ranges", "Dashboard login IP ranges", ("AC-3", "AC-17", "CM-7"), ("PR.AA-05", "PR.PS-01"), "Medium",
        "Restrict Dashboard logins to the organization's known management IP ranges. "
        "Confirm a current administrator address is included before enabling.",
    ),
    Check(
        "api_ip_restrictions", "API key IP restrictions", ("AC-3", "AC-17", "CM-7"), ("PR.AA-05", "PR.PS-01"), "High",
        "Restrict API key use to the source IP ranges of approved integrations and administrators.",
    ),
)

_MX = (
    Check(
        "mx_anti_malware", "MX anti-malware", ("SI-3",), ("DE.CM-09",), "High",
        "Enable Advanced Malware Protection under Security & SD-WAN > Threat protection. If the license "
        "or model does not support it, license the feature or document a compensating control.",
    ),
    Check(
        "mx_ips", "MX intrusion prevention", ("SI-4",), ("DE.CM-01",), "High",
        "Set intrusion detection and prevention to Prevention. If the license or model does not support it, "
        "license the feature or document a compensating control.",
    ),
    Check(
        "mx_ip_source_guard", "MX IP source guard", ("SC-7",), ("PR.IR-01",), "Medium",
        "Set IP source address spoofing protection to Block, after reviewing logged traffic for "
        "legitimate sources. If the model does not support it, document a compensating control.",
    ),
    Check(
        "mx_port_forwards", "MX port forwards open to any source", ("SC-7", "SC-7(5)", "AC-4"), ("PR.IR-01",),
        "Critical",
        "Remove the port forward or restrict Allowed remote IPs to known sources. Publish remote "
        "administration over VPN instead. A justified public service is recorded as an exception.",
    ),
)

# Shared by every device family.
_LIFECYCLE = (
    Check(
        "hardware_end_of_support", "Hardware end of support", ("SA-22", "CM-8"), ("ID.AM-01", "ID.AM-08"), "High",
        "Replace hardware that is past end of support, or document a compensating control and a replacement date.",
    ),
    Check(
        "hardware_support_ending", "Hardware support ending within 12 months", ("SA-22", "CM-8"),
        ("ID.AM-01", "ID.AM-08"), "Medium",
        "Budget and schedule replacement before the end-of-support date.",
    ),
    Check(
        "firmware_version", "Firmware version", ("SI-2",), ("PR.PS-02",), "High",
        "Upgrade to a current stable release that Meraki supports, in a scheduled maintenance window.",
    ),
    Check(
        "subscription_end", "Subscription end date", ("SA-22",), ("PR.PS-02",), "High",
        "Renew the subscription before it ends and resolve any out-of-compliance state.",
    ),
)

_SWITCHING = (
    Check(
        "switch_rstp", "Rapid Spanning Tree", ("CM-6",), ("PR.PS-01",), "Medium",
        "Enable RSTP under Switching > Switch settings.",
    ),
    Check(
        "switch_bridge_priority", "STP bridge priority", ("CM-6",), ("PR.PS-01",), "Low",
        "For review. Set the STP bridge priority so the intended core switch is the root bridge.",
    ),
    Check(
        "switch_bpdu_guard", "BPDU guard on access ports", ("CM-6",), ("PR.PS-01",), "Medium",
        "Enable BPDU guard on every access port that connects end devices.",
    ),
    Check(
        "switch_dot1x", "Access policy on access ports", ("IA-3", "AC-3"), ("PR.AA-05",), "High",
        "Apply an 802.1X access policy to user-facing access ports. Where a device cannot do 802.1X, "
        "use a MAC allow list and document it.",
    ),
    Check(
        "switch_multiple_macs", "Access ports with more than one MAC", ("IA-3", "AC-3"), ("PR.AA-05",), "Low",
        "For review. Confirm each listed port serves an AP, phone or other expected device, "
        "and not an unmanaged switch.",
    ),
    Check(
        "switch_access_vlan1", "Access ports on VLAN 1", ("AC-4", "SC-7"), ("PR.IR-01",), "Low",
        "Move user and device access ports to a purpose-specific VLAN other than VLAN 1.",
    ),
    Check(
        "switch_trunk_native_vlan1", "Trunks with native VLAN 1", ("AC-4", "SC-7"), ("PR.IR-01",), "Low",
        "Set the native VLAN on trunks to an unused VLAN other than 1, changing both ends together.",
    ),
    Check(
        "switch_trunk_all_vlans", "Trunks allowing all VLANs", ("AC-4", "SC-7"), ("PR.IR-01",), "Low",
        "Restrict each trunk's allowed VLANs to the VLANs the link needs.",
    ),
    Check(
        "switch_trunk_single_vlan", "Trunks allowing a single VLAN", ("AC-4", "SC-7"), ("PR.IR-01",), "Low",
        "For review. Confirm each listed port needs to be a trunk; an access port may be intended.",
    ),
    Check(
        "switch_dhcp_policy", "DHCP server policy", ("SC-7",), ("PR.IR-01",), "Medium",
        "Set the default DHCP server policy to block and allow only the authorized DHCP servers.",
    ),
    Check(
        "switch_arp_inspection", "Dynamic ARP inspection", ("SC-7",), ("PR.IR-01",), "Medium",
        "Enable dynamic ARP inspection after trusted ports and DHCP snooping bindings are confirmed.",
    ),
    Check(
        "switch_lacp", "LACP groups", ("CM-6",), ("PR.PS-01",), "Low",
        "For review. Confirm link aggregation matches the intended uplink design.",
    ),
    Check(
        "switch_qos", "QoS rules", ("CM-6",), ("PR.PS-01",), "Low",
        "For review. Confirm QoS rules match the intended traffic priorities.",
    ),
)

_WIRELESS = (
    Check(
        "wireless_ssid_security", "SSID encryption", ("AC-18", "AC-18(1)", "SC-8(1)"), ("PR.DS-02",), "High",
        "Require WPA2 or WPA3 and remove open, WEP and WPA1 access. Move to WPA3 where clients allow. "
        "An open guest network needs isolation from internal networks.",
    ),
    Check(
        "wireless_ssid_summary", "Enabled SSIDs", ("AC-18", "AC-18(1)", "SC-8(1)"), ("PR.DS-02",), "Low",
        "For review. Confirm every enabled SSID is still needed and disable the rest.",
    ),
)

_CAMERAS = (
    Check(
        "camera_external_rtsp", "Camera external RTSP", ("CM-7", "SC-8"), ("PR.DS-02",), "High",
        "Disable external RTSP on the camera. If a recorder needs the stream, restrict who can reach "
        "it and record an exception.",
    ),
    Check(
        "camera_summary", "Cameras with external RTSP", ("CM-7", "SC-8"), ("PR.DS-02",), "Low",
        "For review. See the per-camera rows for any camera with external RTSP enabled.",
    ),
)

_VPN = (
    Check(
        "vpn_peer_crypto", "Third-party IPsec cryptography", ("SC-8(1)", "SC-12", "SC-13"), ("PR.DS-02",), "High",
        "Use IKEv2 with AES-256, SHA-256 or stronger, DH group 14 or stronger and PFS enabled, changing both "
        "ends of the tunnel in the same window. Replace a policy preset with an explicit policy so the "
        "algorithms can be verified.",
    ),
    Check(
        "vpn_firewall_any_any", "VPN firewall deny by default", ("SC-7", "SC-7(5)", "AC-4"), ("PR.IR-01",), "High",
        "Add allow rules for the required flows between sites and peers, then a deny any/any rule above "
        "Meraki's default allow rule. Inventory live VPN traffic before enabling the deny.",
    ),
    Check(
        "vpn_firewall_logging", "VPN firewall rule logging", ("AU-2", "AU-9"), ("PR.PS-04",), "Medium",
        "Enable syslog on the VPN firewall rules that need an audit trail, including the deny rule, and "
        "send the logs to a protected syslog server.",
    ),
    Check(
        "vpn_site_to_site", "Site-to-site VPN configuration", ("AC-17", "AC-17(2)"), ("PR.DS-02",), "Low",
        "For review. Confirm the VPN mode, hubs, advertised subnets and NAT traversal match the intended design.",
    ),
    Check(
        "vpn_auto_peer", "Auto VPN peer reachability", ("AC-17", "AC-17(2)"), ("PR.DS-02",), "Medium",
        "Find out why the tunnel is down (uplink, NAT, upstream firewall) and restore it, or remove the "
        "peer from the topology if the site is retired.",
    ),
    Check(
        "vpn_client_users", "Client VPN user expiration", ("AC-2", "AC-2(3)"), ("PR.AA-01",), "High",
        "Set an expiration date on each Client VPN authorization and remove users who no longer need access.",
    ),
)

_NETWORK_ACCESS = (
    Check(
        "ssid_enterprise_auth", "SSID enterprise authentication", ("IA-2", "AC-3", "AC-18(1)"),
        ("PR.AA-03", "PR.AA-05"), "Medium",
        "Use 802.1X for SSIDs that reach internal resources. A PSK or open SSID is acceptable only where "
        "it is an intended guest or IoT network, isolated from internal networks.",
    ),
    Check(
        "radius_radsec", "RADIUS over TLS (RadSec)", ("SC-8(1)",), ("PR.DS-02",), "Medium",
        "Enable RadSec for each RADIUS server, after confirming the server supports it and the "
        "certificates are in place on both ends.",
    ),
    Check(
        "radius_accounting", "RADIUS accounting", ("AU-12",), ("PR.AA-03", "PR.AA-05"), "Medium",
        "Enable RADIUS accounting and configure an accounting server so network sessions are recorded.",
    ),
    Check(
        "radius_server_redundancy", "RADIUS server redundancy", ("IA-2", "IA-3"), ("PR.AA-03",), "Low",
        "For review. Add a second RADIUS server so one outage does not stop network authentication.",
    ),
    Check(
        "mx_outbound_deny_default", "MX outbound firewall deny by default", ("SC-7", "SC-7(5)"), ("PR.IR-01",),
        "High",
        "Add allow rules for the required outbound flows, then a deny any/any rule above Meraki's default "
        "allow rule. Inventory live outbound traffic before enabling the deny.",
    ),
)

_LOGGING = (
    Check(
        "syslog_server", "Syslog server configured", ("AU-2", "AU-12"), ("PR.PS-04",), "High",
        "Configure a syslog server under Network-wide > General > Reporting and select the event log "
        "roles for the devices in the network.",
    ),
    Check(
        "alert_recipients", "Alert recipients configured", ("AU-6", "SI-4(5)"), ("DE.CM-09",), "Medium",
        "Enable the alerts that matter for the network under Network-wide > Alerts and send them to a "
        "monitored mailbox, webhook or SNMP receiver.",
    ),
    Check(
        "change_log_review", "Change log review", ("AU-6",), ("PR.PS-04",), "Low",
        "Review Organization > Change log on a defined schedule and reconcile changes against approved "
        "change records.",
    ),
)

# Answered by interview or by hand; nothing here is read from the API. PM controls are not allocated
# to the Moderate baseline, so they are named in the text as a reference and not listed as controls.
GOVERN = (
    Check(
        "gv_policy", "Security policy exists and is reviewed", ("PL-1", "PL-2"), ("GV.PO",), "Medium",
        "Interview: confirm a cybersecurity policy covering the Meraki environment exists, is approved and "
        "is reviewed on a defined schedule.",
    ),
    Check(
        "gv_roles", "Security roles and responsibilities", ("PL-2",), ("GV.RR",), "Medium",
        "Interview: confirm who owns network security decisions, Dashboard administration and incident "
        "response. PM-2 applies as a reference.",
    ),
    Check(
        "gv_risk", "Risk appetite and risk process", ("RA-3",), ("GV.RM",), "Medium",
        "Interview: confirm the organization has a stated risk appetite and a process for assessing and "
        "accepting risk. PM-9 applies as a reference.",
    ),
    Check(
        "gv_supply_chain", "Cisco and the MSP managed as suppliers", ("SA-4", "SA-9"), ("GV.SC",), "Medium",
        "Interview: confirm Cisco and any managed service provider are tracked as suppliers, with security "
        "requirements and access reviewed.",
    ),
    Check(
        "gv_oversight", "Audit results are reviewed", ("CA-7",), ("GV.OV",), "Medium",
        "Interview: confirm who reviews the results of this audit and how findings are tracked to closure.",
    ),
)

_CLIENT_VPN_HOW = " Check by hand in Dashboard under Security & SD-WAN > Client VPN, on each MX network."

MANUAL_VPN = (
    Check(
        "client_vpn_scope", "Client VPN: enabled only on networks that need it", ("AC-17", "CM-7"),
        ("PR.PS-01",), "Medium", "Disable Client VPN where there is no current need." + _CLIENT_VPN_HOW,
    ),
    Check(
        "client_vpn_auth",
        "Client VPN: authentication type is Active Directory or RADIUS with MFA, not Meraki cloud accounts",
        ("IA-2(1)", "IA-2(2)"), ("PR.AA-03",), "High",
        "Authenticate users against Active Directory or RADIUS with MFA." + _CLIENT_VPN_HOW,
    ),
    Check(
        "client_vpn_auth_server",
        "Client VPN: AD/RADIUS server reachable, uses LDAPS or RADSEC where offered, and no shared secrets reused",
        ("SC-8(1)", "IA-5"), ("PR.DS-02",), "Medium",
        "Protect the authentication traffic and use a unique shared secret." + _CLIENT_VPN_HOW,
    ),
    Check(
        "client_vpn_crypto", "Client VPN: IPsec/Cisco Secure Client policy uses no legacy L2TP or weak ciphers",
        ("AC-17(2)", "SC-13"), ("PR.DS-02",), "High",
        "Move clients off legacy L2TP and remove weak ciphers." + _CLIENT_VPN_HOW,
    ),
    Check(
        "client_vpn_addressing",
        "Client VPN: DNS servers and client subnet are set and the subnet is not overlapping with LAN",
        ("CM-6", "SC-7"), ("PR.IR-01",), "Low",
        "Set DNS servers and a dedicated, non-overlapping client subnet." + _CLIENT_VPN_HOW,
    ),
    Check(
        "client_vpn_least_privilege",
        "Client VPN: group policy or firewall rules restrict VPN users to required resources only",
        ("AC-4", "AC-6"), ("PR.AA-05",), "High",
        "Restrict VPN users to the resources their role needs." + _CLIENT_VPN_HOW,
    ),
    Check(
        "client_vpn_logging", "Client VPN: logs go to syslog and VPN login failures raise an alert",
        ("AU-2", "AU-6", "SI-4(5)"), ("PR.PS-04", "DE.CM-09"), "Medium",
        "Send VPN events to syslog and alert on login failures." + _CLIENT_VPN_HOW,
    ),
    Check(
        "vpn_peer_psk", "Third-party IPsec: pre-shared keys are strong and unique per peer (the API masks them)",
        ("IA-5", "SC-12"), ("PR.DS-02",), "High",
        "Confirm each third-party peer has its own strong pre-shared key and rotate any that is weak or shared.",
    ),
)

# Outcome text from CSF 2.0. GV.* entries are category text.
_CSF_TEXT = {
    "DE.CM-01": "Networks and network services are monitored to find potentially adverse events",
    "DE.CM-09": "Computing hardware and software, runtime environments, and their data are monitored to find "
                "potentially adverse events",
    "GV.OV": "Results of organization-wide cybersecurity risk management activities and performance are used to "
             "inform, improve, and adjust the risk management strategy",
    "GV.PO": "Organizational cybersecurity policy is established, communicated, and enforced",
    "GV.RM": "The organization's priorities, constraints, risk tolerance and appetite statements, and assumptions "
             "are established, communicated, and used to support operational risk decisions",
    "GV.RR": "Cybersecurity roles, responsibilities, and authorities to foster accountability, performance "
             "assessment, and continuous improvement are established and communicated",
    "GV.SC": "Cyber supply chain risk management processes are identified, established, managed, monitored, and "
             "improved by organizational stakeholders",
    "ID.AM-01": "Inventories of hardware managed by the organization are maintained",
    "ID.AM-08": "Systems, hardware, software, services, and data are managed throughout their life cycles",
    "PR.AA-01": "Identities and credentials for authorized users, services, and hardware are managed by the "
                "organization",
    "PR.AA-03": "Users, services, and hardware are authenticated",
    "PR.AA-05": "Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, "
                "and reviewed, and incorporate the principles of least privilege and separation of duties",
    "PR.DS-02": "The confidentiality, integrity, and availability of data-in-transit are protected",
    "PR.IR-01": "Networks and environments are protected from unauthorized logical access and usage",
    "PR.PS-01": "Configuration management practices are established and applied",
    "PR.PS-02": "Software is maintained, replaced, and removed commensurate with risk",
    "PR.PS-04": "Log records are generated and made available for continuous monitoring",
}

# 800-53 Rev. 5 control ID to (title, excerpt of the control statement).
_CONTROL_TEXT = {
    "AC-2": ("Account Management",
             "Define and document the types of accounts allowed and specifically prohibited for use within the "
             "system; ..."),
    "AC-2(3)": ("Account Management | Disable Accounts",
                "Disable accounts within [Assignment: organization-defined time period] when the accounts: ..."),
    "AC-3": ("Access Enforcement",
             "Enforce approved authorizations for logical access to information and system resources in accordance "
             "with applicable access control policies."),
    "AC-4": ("Information Flow Enforcement",
             "Enforce approved authorizations for controlling the flow of information within the system and between "
             "connected systems based on [Assignment: organization-defined information flow control policies]."),
    "AC-6": ("Least Privilege",
             "Employ the principle of least privilege, allowing only authorized accesses for users (or processes "
             "acting on behalf of users) that are necessary to accomplish assigned organizational tasks."),
    "AC-6(5)": ("Least Privilege | Privileged Accounts",
                "Restrict privileged accounts on the system to [Assignment: organization-defined personnel or roles]."),
    "AC-7": ("Unsuccessful Logon Attempts",
             "Enforce a limit of [Assignment: organization-defined number] consecutive invalid logon attempts by a "
             "user during a [Assignment: organization-defined time period] ..."),
    "AC-12": ("Session Termination",
              "Automatically terminate a user session after [Assignment: organization-defined conditions or trigger "
              "events]."),
    "AC-17": ("Remote Access",
              "Establish and document usage restrictions, configuration/connection requirements, and implementation "
              "guidance for each type of remote access allowed; ..."),
    "AC-17(2)": ("Remote Access | Protection of Confidentiality and Integrity Using Encryption",
                 "Implement cryptographic mechanisms to protect the confidentiality and integrity of remote access "
                 "sessions."),
    "AC-18": ("Wireless Access",
              "Establish configuration requirements, connection requirements, and implementation guidance for each "
              "type of wireless access; ..."),
    "AC-18(1)": ("Wireless Access | Authentication and Encryption",
                 "Protect wireless access to the system using authentication of [Selection: users; devices] and "
                 "encryption."),
    "AU-2": ("Event Logging",
             "Identify the types of events that the system is capable of logging in support of the audit function: "
             "[Assignment: organization-defined event types]; ..."),
    "AU-6": ("Audit Record Review, Analysis, and Reporting",
             "Review and analyze system audit records [Assignment: organization-defined frequency] for indications "
             "of [Assignment: organization-defined inappropriate or unusual activity] and the potential impact of "
             "the inappropriate or unusual activity; ..."),
    "AU-9": ("Protection of Audit Information",
             "Protect audit information and audit logging tools from unauthorized access, modification, and "
             "deletion; ..."),
    "AU-12": ("Audit Record Generation",
              "Provide audit record generation capability for the event types the system is capable of auditing ..."),
    "CA-7": ("Continuous Monitoring",
             "Develop a system-level continuous monitoring strategy and implement continuous monitoring in "
             "accordance with the organization-level continuous monitoring strategy ..."),
    "CM-6": ("Configuration Settings",
             "Establish and document configuration settings for components employed within the system that reflect "
             "the most restrictive mode consistent with operational requirements using [Assignment: "
             "organization-defined common secure configurations]; ..."),
    "CM-7": ("Least Functionality",
             "Configure the system to provide only [Assignment: organization-defined mission-essential "
             "capabilities] ..."),
    "CM-8": ("System Component Inventory",
             "Develop and document an inventory of system components that: ..."),
    "IA-2": ("Identification and Authentication (Organizational Users)",
             "Uniquely identify and authenticate organizational users and associate that unique identification with "
             "processes acting on behalf of those users."),
    "IA-2(1)": ("Identification and Authentication (Organizational Users) | Multi-factor Authentication to "
                "Privileged Accounts",
                "Implement multi-factor authentication for access to privileged accounts."),
    "IA-2(2)": ("Identification and Authentication (Organizational Users) | Multi-factor Authentication to "
                "Non-privileged Accounts",
                "Implement multi-factor authentication for access to non-privileged accounts."),
    "IA-3": ("Device Identification and Authentication",
             "Uniquely identify and authenticate [Assignment: organization-defined devices and/or types of devices] "
             "before establishing a [Selection: local; remote; network] connection."),
    "IA-5": ("Authenticator Management", "Manage system authenticators by: ..."),
    "IA-5(1)": ("Authenticator Management | Password-based Authentication",
                "For password-based authentication: ..."),
    "PL-1": ("Policy and Procedures",
             "Develop, document, and disseminate to [Assignment: organization-defined personnel or roles]: ..."),
    "PL-2": ("System Security and Privacy Plans",
             "Develop security and privacy plans for the system that: ..."),
    "RA-3": ("Risk Assessment", "Conduct a risk assessment, including: ..."),
    "SA-4": ("Acquisition Process",
             "Include the following requirements, descriptions, and criteria, explicitly or by reference, using "
             "[Selection: standardized contract language; [Assignment: organization-defined contract language] ] in "
             "the acquisition contract for the system, system component, or system service: ..."),
    "SA-9": ("External System Services",
             "Require that providers of external system services comply with organizational security and privacy "
             "requirements and employ the following controls: [Assignment: organization-defined controls]; ..."),
    "SA-22": ("Unsupported System Components",
              "Replace system components when support for the components is no longer available from the developer, "
              "vendor, or manufacturer; ..."),
    "SC-7": ("Boundary Protection",
             "Monitor and control communications at the external managed interfaces to the system and at key "
             "internal managed interfaces within the system; ..."),
    "SC-7(5)": ("Boundary Protection | Deny by Default — Allow by Exception",
                "Deny network communications traffic by default and allow network communications traffic by "
                "exception [Selection: at managed interfaces; for [Assignment: organization-defined systems] ]."),
    "SC-8": ("Transmission Confidentiality and Integrity",
             "Protect the [Selection: confidentiality; integrity] of transmitted information."),
    "SC-8(1)": ("Transmission Confidentiality and Integrity | Cryptographic Protection",
                "Implement cryptographic mechanisms to [Selection: prevent unauthorized disclosure of information; "
                "detect changes to information] during transmission."),
    "SC-12": ("Cryptographic Key Establishment and Management",
              "Establish and manage cryptographic keys when cryptography is employed within the system in accordance "
              "with the following key management requirements: [Assignment: organization-defined requirements]."),
    "SC-13": ("Cryptographic Protection",
              "Determine the [Assignment: organization-defined cryptographic uses] ..."),
    "SI-2": ("Flaw Remediation", "Identify, report, and correct system flaws; ..."),
    "SI-3": ("Malicious Code Protection",
             "Implement [Selection: signature-based; non-signature-based] malicious code protection mechanisms at "
             "system entry and exit points to detect and eradicate malicious code; ..."),
    "SI-4": ("System Monitoring", "Monitor the system to detect: ..."),
    "SI-4(5)": ("System Monitoring | System-generated Alerts",
                "Alert [Assignment: organization-defined personnel or roles] when the following system-generated "
                "indications of compromise or potential compromise occur: [Assignment: organization-defined "
                "compromise indicators]."),
}

# check id to (display ID, assessment area, plain-language description).
_ORG, _ADM, _NAC, _FW, _SW, _WL, _VPNA, _CAM, _LOG, _LC, _GOV = AREAS
_REPORT = {
    "two_factor_enforced": ("ADM-2FA-01", _ADM, "Whether the organization requires a second factor, in addition to a password, to sign in to the Meraki Dashboard."),
    "admin_2fa": ("ADM-2FA-02", _ADM, "Whether each person who administers the Meraki Dashboard has a second sign-in factor. Without one, a stolen password is enough to take over the account."),
    "strong_passwords": ("ADM-PWD-01", _ADM, "Whether the Dashboard rejects weak administrator passwords."),
    "password_length": ("ADM-PWD-02", _ADM, "The shortest password the Dashboard accepts. Short passwords are easier to guess."),
    "password_expiry": ("ADM-PWD-03", _ADM, "Whether Dashboard passwords are set to expire on a schedule."),
    "password_reuse": ("ADM-PWD-04", _ADM, "How many previous passwords an administrator is prevented from reusing."),
    "lockout": ("ADM-LOCK-01", _ADM, "Whether an account is locked after repeated wrong passwords, which limits password guessing."),
    "idle_timeout": ("ADM-SESS-01", _ADM, "Whether an unattended Dashboard session is signed out automatically."),
    "saml": ("ADM-SSO-01", _ADM, "Whether Dashboard sign-in goes through the organization's own identity provider."),
    "inactive_admin": ("ADM-ACCT-01", _ADM, "An administrator account that has not been used recently. Unused accounts are easy to overlook if they are misused."),
    "full_admin_count": ("ADM-ACCT-02", _ADM, "How many people can change everything in the Meraki organization."),
    "admin_api_keys": ("ADM-API-01", _ADM, "Which administrators hold API keys. A key can act as that administrator without an interactive sign-in."),
    "api_enabled": ("ORG-API-01", _ORG, "Whether the organization can be read or changed through the Meraki API."),
    "snmp_v2c": ("ORG-SNMP-01", _ORG, "Whether monitoring data can be read with SNMP version 2c, which has no encryption and uses a shared plain-text string as its password."),
    "login_ip_ranges": ("ORG-IP-01", _ORG, "Whether Dashboard sign-in is limited to known network addresses."),
    "api_ip_restrictions": ("ORG-IP-02", _ORG, "Whether API keys only work from known network addresses."),
    "mx_anti_malware": ("MX-AMP-01", _FW, "Whether the firewall checks downloads for known malicious files."),
    "mx_ips": ("MX-IPS-01", _FW, "Whether the firewall detects and blocks traffic that matches known attacks."),
    "mx_ip_source_guard": ("MX-SPOOF-01", _FW, "Whether the firewall blocks traffic that pretends to come from an address it does not own."),
    "mx_port_forwards": ("MX-PF-01", _FW, "A rule that lets anyone on the internet connect to a system inside the network."),
    "mx_outbound_deny_default": ("MX-OUT-01", _FW, "Whether outbound traffic is limited to what the business needs, or everything is allowed out by default."),
    "hardware_end_of_support": ("LC-EOS-01", _LC, "A device the manufacturer no longer supports, so new security flaws in it may never be fixed."),
    "hardware_support_ending": ("LC-EOS-02", _LC, "A device whose manufacturer support ends within the next year."),
    "firmware_version": ("LC-FW-01", _LC, "Whether devices run a software release that still receives security fixes."),
    "subscription_end": ("LC-SUB-01", _LC, "Whether the Meraki subscription that keeps devices managed and protected is current."),
    "switch_rstp": ("SW-STP-01", _SW, "Whether switches automatically block network loops, which can take a site offline."),
    "switch_bridge_priority": ("SW-STP-02", _SW, "Which switch is configured to lead loop prevention."),
    "switch_bpdu_guard": ("SW-STP-03", _SW, "Whether a user port shuts off if someone plugs a switch into it."),
    "switch_dot1x": ("NAC-WIRED-01", _NAC, "Whether a device must identify itself before a wall port gives it network access."),
    "switch_multiple_macs": ("NAC-WIRED-02", _NAC, "Ports with more than one device behind them, which can indicate an unmanaged switch."),
    "switch_access_vlan1": ("SW-VLAN-01", _SW, "User or device ports left on the factory default network segment (VLAN 1)."),
    "switch_trunk_native_vlan1": ("SW-VLAN-02", _SW, "Links between switches that place untagged traffic on the factory default segment (VLAN 1)."),
    "switch_trunk_all_vlans": ("SW-VLAN-03", _SW, "Links that carry every network segment, whether or not the far end needs them."),
    "switch_trunk_single_vlan": ("SW-VLAN-04", _SW, "Ports configured as multi-segment links that carry only one segment."),
    "switch_dhcp_policy": ("SW-DHCP-01", _SW, "Whether an unauthorized device can hand out IP addresses and redirect other devices' traffic."),
    "switch_arp_inspection": ("SW-ARP-01", _SW, "Whether switches block a device from impersonating another device or the gateway."),
    "switch_lacp": ("SW-LACP-01", _SW, "How switch ports are bundled together into combined links."),
    "switch_qos": ("SW-QOS-01", _SW, "Which traffic the switches are told to prioritize."),
    "wireless_ssid_security": ("WL-ENC-01", _WL, "Whether traffic on a wireless network is encrypted with a current standard."),
    "wireless_ssid_summary": ("WL-SSID-01", _WL, "The wireless networks that are currently switched on."),
    "camera_external_rtsp": ("CAM-RTSP-01", _CAM, "Whether a camera offers its video as a direct stream outside the Meraki platform."),
    "camera_summary": ("CAM-RTSP-02", _CAM, "How many cameras offer a direct video stream outside the Meraki platform."),
    "vpn_peer_crypto": ("VPN-IPSEC-01", _VPNA, "Whether a tunnel to another company or platform uses current encryption settings."),
    "vpn_firewall_any_any": ("VPN-FW-01", _VPNA, "Whether traffic between sites over VPN is limited to what is needed, or everything is allowed."),
    "vpn_firewall_logging": ("LOG-VPN-01", _LOG, "Whether traffic matching the VPN firewall rules is recorded."),
    "vpn_site_to_site": ("VPN-S2S-01", _VPNA, "How this site is connected to the organization's other sites."),
    "vpn_auto_peer": ("VPN-S2S-02", _VPNA, "Whether the Meraki-managed tunnels between sites are up."),
    "vpn_client_users": ("VPN-CLIENT-01", _VPNA, "Whether remote-access VPN accounts expire, or stay valid indefinitely."),
    "ssid_enterprise_auth": ("NAC-WIFI-01", _NAC, "Whether people join a wireless network with their own credentials, or with a password everyone shares (or none)."),
    "radius_radsec": ("NAC-RAD-01", _NAC, "Whether sign-in traffic between Meraki devices and the authentication (RADIUS) server is encrypted with TLS."),
    "radius_accounting": ("NAC-RAD-02", _NAC, "Whether network sign-ins and sessions are recorded on the authentication (RADIUS) server."),
    "radius_server_redundancy": ("NAC-RAD-03", _NAC, "Whether a second authentication (RADIUS) server is configured in case the first is down."),
    "syslog_server": ("LOG-SYSLOG-01", _LOG, "Whether device events are sent to a log server, where they can be kept and investigated."),
    "alert_recipients": ("LOG-ALERT-01", _LOG, "Whether anyone is notified when the network reports a problem."),
    "change_log_review": ("LOG-CHG-01", _LOG, "Whether someone regularly reviews the record of configuration changes."),
    "gv_policy": ("GV-POL-01", _GOV, "Whether a written, approved security policy covers this environment and is kept up to date."),
    "gv_roles": ("GV-ROLE-01", _GOV, "Whether it is clear who is responsible for network security decisions and incident response."),
    "gv_risk": ("GV-RM-01", _GOV, "Whether the organization has decided how much risk it will accept and how that is approved."),
    "gv_supply_chain": ("GV-SC-01", _GOV, "Whether Cisco and any managed service provider are overseen as security-relevant suppliers."),
    "gv_oversight": ("GV-OV-01", _GOV, "Whether someone reviews assessment results and tracks findings until they are closed."),
    "client_vpn_scope": ("VPN-CLIENT-02", _VPNA, "Whether remote-access VPN is switched on only where it is needed."),
    "client_vpn_auth": ("VPN-CLIENT-03", _VPNA, "How remote-access VPN users prove who they are, including whether a second factor is required."),
    "client_vpn_auth_server": ("VPN-CLIENT-04", _VPNA, "Whether the connection to the server that checks VPN sign-ins is protected."),
    "client_vpn_crypto": ("VPN-CLIENT-05", _VPNA, "Whether remote-access VPN uses current protocols and encryption."),
    "client_vpn_addressing": ("VPN-CLIENT-06", _VPNA, "Whether remote-access VPN clients get proper name resolution and their own address range."),
    "client_vpn_least_privilege": ("VPN-CLIENT-07", _VPNA, "Whether a remote user can reach only the systems their job requires."),
    "client_vpn_logging": ("VPN-CLIENT-08", _VPNA, "Whether remote-access VPN activity is logged and failed sign-ins raise an alert."),
    "vpn_peer_psk": ("VPN-IPSEC-02", _VPNA, "Whether each tunnel to another company or platform has its own strong shared key."),
}


def _with_report_fields(check: Check) -> Check:
    display_id, area, description = _REPORT[check.id]
    return replace(
        check, display_id=display_id, area=area, description=description,
        csf_text={i: _CSF_TEXT[i] for i in check.csf},
        control_text={i: _CONTROL_TEXT[i] for i in check.controls},
    )


CATALOG: dict[str, Check] = {
    check.id: _with_report_fields(check)
    for check in _PORTAL + _MX + _LIFECYCLE + _SWITCHING + _WIRELESS + _CAMERAS + _VPN + _NETWORK_ACCESS + _LOGGING + GOVERN + MANUAL_VPN
}
