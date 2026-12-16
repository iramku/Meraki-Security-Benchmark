import requests
from prettytable import PrettyTable
table= PrettyTable()

# API endpoint for organizations
org_url = 'https://api.meraki.com/api/v1/organizations'

# API endpoint for firewalls
fw_url = 'https://api.meraki.com/api/v1/networks/{}/appliance/'

# Read the file containing the API keys and org IDs
with open("api_keys_org_ids.txt", "r") as f:
    lines = f.readlines()

BASE_URL = 'https://api.meraki.com/api/v1'


def get_all(url, api_key, params=None):
    """GET a list endpoint and follow Link-header pagination."""
    results = []
    while url:
        resp = requests.get(url, headers={'X-Cisco-Meraki-API-Key': api_key}, params=params)
        params = None  # next-page URL already carries the query string
        if not resp.ok:
            print(f"Warning: {url} returned HTTP {resp.status_code} {resp.text[:150]}")
            break
        data = resp.json()
        results.extend(data if isinstance(data, list) else [data])
        url = resp.links.get('next', {}).get('url')
    return results


def fmt_date(value):
    return value[:10] if value else 'N/A'


# Subscription SKU suffix -> edition (assumed mapping; verify against your licensing)
SKU_EDITIONS = {'E': 'Enterprise', 'A': 'Advanced Security'}

# Create a table header
table.field_names = ["Organization", "Network", "Model(s)", "Subscription End", "EOS / EOL", "License Edition", "Anti-Malware (CIS 10)", "Intrusion Prevention (CIS 13)", "Spoof Protection (CIS 7)", "Open Ports From INT (CIS 9)"]
table.align["Organization"] = "l"
table.align["Network"] = "l"
table.align["Model(s)"] = "l"
table.align["Subscription End"] = "l"
table.align["EOS / EOL"] = "l"
table.align["License Edition"] = "l"
table.align["Anti-Malware"] = "l"
table.align["Intrusion Prevention"] = "l"
table.align["Spoof Protection"] = "l"
table.align["Open Ports From INT"] = "r"

# Loop through each line in the file
for line in lines:
    api_key, org_id = line.strip().split(",")

    # Get list of networks for the selected organization
    networks_url = f"https://api.meraki.com/api/v1/organizations/{org_id}/networks"
    response = requests.get(networks_url, headers={'X-Cisco-Meraki-API-Key': api_key})
    if not response.ok:
        print(f"Skipping org '{org_id}': HTTP {response.status_code} {response.text[:200]}. "
              "Check the API key and that the org ID is the numeric ID.")
        continue
    networks = response.json()

    # Filter the networks to find MX firewalls
    mx_firewalls = [network for network in networks if network['productTypes'][0] == 'appliance']

    # Organization name (once per org)
    org_response = requests.get(f"{org_url}/{org_id}", headers={'X-Cisco-Meraki-API-Key': api_key})
    org_name = org_response.json()['name']

    # Appliance inventory (model + EOX), grouped by network
    inventory = get_all(f"{org_url}/{org_id}/inventory/devices", api_key,
                        {'productTypes[]': 'appliance', 'perPage': 1000})
    devices_by_network = {}
    for dev in inventory:
        if dev.get('networkId'):
            devices_by_network.setdefault(dev['networkId'], []).append(dev)

    # Active appliance subscriptions: earliest end date and MX editions
    subs = get_all(f"{BASE_URL}/administered/licensing/subscription/subscriptions", api_key,
                   {'organizationIds[]': org_id})
    subs = [x for x in subs if x.get('status') == 'active' and 'appliance' in x.get('productTypes', [])]
    sub_end = min((x['endDate'] for x in subs if x.get('endDate')), default=None)
    sub_editions = set()
    for x in subs:
        for ent in x.get('entitlements', []):
            sku = ent.get('sku', '')
            if sku.startswith('LIC-MX-'):
                suffix = sku.rsplit('-', 1)[-1]
                sub_editions.add(SKU_EDITIONS.get(suffix, sku))
    subscription_edition = ', '.join(sorted(sub_editions)) if sub_editions else None

    # Loop through the firewall list
    for firewall in mx_firewalls:

        
        # Network Name
        network_name = firewall['name']

        # Model(s), EOX and license edition for this network
        net_devices = devices_by_network.get(firewall['id'], [])
        models = ', '.join(sorted({d['model'] for d in net_devices if d.get('model')})) or 'N/A'
        eos = sorted({"Sale " + fmt_date(d['eox'].get('endOfSaleAt')) + " / Support " + fmt_date(d['eox'].get('endOfSupportAt'))
                      for d in net_devices if d.get('eox')})
        eox_text = '; '.join(eos) if eos else 'N/A'
        license_edition = subscription_edition or 'N/A'

        # Get anti-malware settings
        fw_url_antimalware = (fw_url + "security//malware")
        firewall_settings = requests.get(fw_url_antimalware.format(firewall['id']), headers={'X-Cisco-Meraki-API-Key': api_key}).json()
        anti_malware_enabled = firewall_settings['mode']

        # Get intrusion prevention settings
        fw_url_intrusion = (fw_url + "security//intrusion")
        firewall_settings = requests.get(fw_url_intrusion.format(firewall['id']), headers={'X-Cisco-Meraki-API-Key': api_key}).json()
        if 'mode' in firewall_settings:
            intrusion_prevention_enabled = firewall_settings['mode']
        else:
            intrusion_prevention_enabled = "Not Supported"
    
        # Get Ip Spoof Protection settings
        fw_url_spoof = (fw_url + "firewall//settings")
        firewall_settings = requests.get(fw_url_spoof.format(firewall['id']), headers={'X-Cisco-Meraki-API-Key': api_key}).json()
        spoof_protection_enabled = firewall_settings['spoofingProtection']['ipSourceGuard']['mode']

        # Get port forwarding rules
        fw_url_port_forwarding = (fw_url + "firewall//portForwardingRules")
        firewall_rules = requests.get(fw_url_port_forwarding.format(firewall['id']), headers={'X-Cisco-Meraki-API-Key': api_key}).json()
        
        # Get the list of open public ports
        if 'rules' in firewall_rules and firewall_rules['rules']:
            open_ports = ''
            for rule in firewall_rules['rules']:
                 if rule['allowedIps'] == ['any']:
                    open_ports += str(rule['publicPort']) + ', '
            if open_ports:
                    open_ports = open_ports[:-2]  # Remove the last comma and space
            else:
                open_ports = 'None' # No open ports found
        else:
            open_ports = 'None' # No Port forwarding rules found
        
        # Add rows to the table
        table.add_row([org_name, network_name, models, fmt_date(sub_end), eox_text, license_edition, anti_malware_enabled, intrusion_prevention_enabled, spoof_protection_enabled, open_ports])

# Print the results
print (table)
