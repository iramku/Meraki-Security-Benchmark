# Meraki Security Audit

A read-only security assessment of Cisco Meraki organizations, mapped to NIST CSF 2.0 and to the NIST SP 800-53
Rev. 5 Moderate controls that Meraki configuration can partly evidence, with a section on post-quantum
cryptography (PQC) readiness.

It works in two commands, with an engineer review between them:

1. `python3 -m meraki_audit audit` reads the configuration and writes a findings register (xlsx).
2. An engineer reviews and edits the register.
3. `python3 -m meraki_audit report <register.xlsx>` writes the client report (HTML) from the reviewed register.

The checks and their mappings are listed in [Meraki-Security-Baseline.md](Meraki-Security-Baseline.md).

## Install

Requires Python 3.11 or later, and a Meraki Dashboard API key that can read each organization you assess.

```sh
git clone <this repository>
cd Meraki-Security-Benchmark
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Run the commands from the repository folder. The default paths for the keys file, the output folder and the logo
are relative to the current directory.

## Keys file

Create `api_keys_org_ids.txt` with one organization per line, as the API key, a comma, and the numeric
organization ID:

```
<api_key>,<organization_id>
<another_api_key>,<another_organization_id>
```

Blank lines are ignored. A line without exactly two fields, or with a non-numeric organization ID, is skipped and
reported by line number. The file holds secrets: do not commit it or share it.

## 1. Audit

```sh
python3 -m meraki_audit audit
python3 -m meraki_audit audit --keys path/to/keys.txt --out path/to/output
```

| Option | Default | Meaning |
|---|---|---|
| `--keys` | `api_keys_org_ids.txt` | Keys file |
| `--out` | `output` | Output root folder |

The audit sends GET requests only and changes nothing in Meraki. For each organization it prints a count per status
and the path of the register:

```
output/<run-date>/<organization name>-<organization id>/register.xlsx
```

An existing register is never overwritten; another run on the same day writes `register-2.xlsx`, and so on. The exit
code is non-zero if any organization could not be audited or any line of the keys file was skipped.

`output/` contains client data and is gitignored. If you pass a different `--out`, keep it out of git yourself.

## 2. Engineer review

The register has four sheets:

- `Findings`: one row per check result, with evidence, status, severity, mappings and remediation.
- `PQC`: cryptographic uses, with a readiness bucket, harvest-now-decrypt-later exposure and an action.
- `Manual checks`: items the API cannot answer, such as governance interview questions and Client VPN settings.
- `Inventory`: devices with model, firmware, end-of-sale and end-of-support dates, and subscription end.

Each result has one of these statuses:

| Status | Meaning |
|---|---|
| `Pass` | The observed configuration meets the check |
| `Fail` | A finding |
| `Manual` | Needs an answer by interview or by hand |
| `Not assessed` | The data could not be read or was incomplete. Neither a pass nor a finding |
| `Not applicable` | The thing being checked does not exist |
| `Info` | Recorded for review, with no pass or fail |
| `Risk accepted` | Set by the engineer only, for an intentional exception. Never counted as a pass |

To review:

- **Answer `Manual` rows** (on the `Manual checks` sheet, and any `Manual` rows on `Findings`) by changing `Status`
  to the result. The report does not print a list of passed rows, so record anything that must be kept in your own
  notes. Rows left as `Manual` are printed as open items, with the text in `Reason` (or `Evidence` if `Reason` is
  empty).
- **Accept a risk** by setting `Status` to `Risk accepted` and writing why in the `Acceptance reason` column (the last
  column). The `Reason` column is written by the audit and does not count. `report` refuses to run while any
  `Risk accepted` row has an empty `Acceptance reason`.
- Do not change the `ID` column, rename or remove sheets or columns, or combine organizations in one register.

## 3. Report

```sh
python3 -m meraki_audit report "output/<run-date>/<organization name>-<organization id>/register.xlsx"
```

| Option | Default | Meaning |
|---|---|---|
| `--logo` | `assets/private/braden-logo.png` | PNG or JPEG logo embedded in the report |

`report` makes no API calls. It writes `report.html` next to the register (`report-2.html` and so on if one exists):
one self-contained file that opens in a browser and prints to PDF. The assessment date is read from the
`<run-date>` folder name, so keep the register in the folder the audit created. If the register fails validation,
the problems are listed and no report is written.

The logo is a local file and is not in git (`assets/private/` is gitignored). Put it at
`assets/private/braden-logo.png` or pass `--logo`. Without a readable logo, the report is still written, with a text
wordmark in its place and a warning on the console.

## Thresholds

Values that 800-53 leaves organization-defined use these defaults. Each can be overridden for one run with a flag
on the `audit` command; the values apply to every organization in that run. For example:

```bash
python3 -m meraki_audit audit --idle-timeout-max 10 --min-firmware appliance=18.107 --min-firmware switch=16.2
```

(The versions are illustrative.)

| Flag | Default | Effect |
|---|---|---|
| `--inactive-admin-days` | 90 | An admin inactive for longer fails |
| `--idle-timeout-max` | 15 | A Dashboard idle timeout longer than this many minutes fails |
| `--lockout-max` | 5 | Account lockout after more than this many attempts fails |
| `--min-password-length` | 15 | A shorter minimum password length fails |
| `--eos-warning-days` | 365 | Hardware whose support ends within this many days fails (hardware past end of support always fails) |
| `--subscription-warning-days` | 90 | A subscription that ends within this many days fails (an expired one always fails) |
| `--min-firmware product=version` | none | Minimum supported version for `appliance`, `switch`, `wireless` or `camera`; repeat the flag for each product type |

## Limitations

- **Not yet validated against a live organization.** The test suite uses fixture API responses, and the comparison
  against the output of the older scripts on a real organization has not been run. Verify results against Dashboard
  before giving a report to a client.
- **Firmware end of support needs configured minimums.** No minimum is set by default, so until you pass
  `--min-firmware` for a product type the audit does not decide that its firmware release is no longer supported.
- Only controls that Meraki configuration can partly evidence are tested, and all mappings are best-fit. The output
  is not a full 800-53 assessment or an authorization.
- PQC rows describe observed or unobservable cryptography. They make no claim that any connection resists a quantum
  computer.
- Subscription checks read subscription licensing records only. If none are returned (for example with co-term
  licensing), the check is `Not assessed`.
- Systems Manager, MT sensors and MG cellular configuration checks are not included.
- The API client talks to `api.meraki.com`.

## Tests

```sh
python3 -m unittest discover -s tests -t . -v
```

No API key or network access is needed.

## Older scripts

`Meraki-Baseline-Security.py` (MX) and `Meraki-Baseline-Security-Infrastructure.py` (switches, wireless, cameras,
organization settings, VPN) are the earlier table-printing scripts. They remain available alongside `meraki_audit`
and do not produce the register or the report.

## License

GPL-3.0. See the LICENSE file.
