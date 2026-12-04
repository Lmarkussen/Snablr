# Configuration

Snablr can be configured with:

- built-in defaults
- a YAML config file
- CLI flags

The default runtime config file is:

- `configs/config.yaml`

Example profiles live under:

- `examples/config.basic.yaml`
- `examples/config.domain.yaml`
- `examples/config.targeted.yaml`
- `examples/config.production.yaml`

## Configuration Precedence

Snablr applies configuration in this order:

1. built-in defaults
2. YAML config file
3. CLI flags

CLI flags always win for the current run.

Example:

```bash
snablr scan \
  --config examples/config.domain.yaml \
  --share SYSVOL \
  --max-scan-time 30m
```

In that example:

- the YAML file provides the base config
- `--share` overrides the configured share list
- `--max-scan-time` overrides the configured time limit

## Top-Level Sections

The config file is grouped into:

- `app`
- `scan`
- `archives`
- `sqlite`
- `suppression`
- `rules`
- `output`

## `app`

Example:

```yaml
app:
  name: snablr
  log_level: info
  banner_path: internal/ui/assets/snablr.txt
```

Fields:

- `name`
  Display name used by the application. This should normally remain `snablr`.
- `log_level`
  Logging verbosity. Typical values are `debug`, `info`, `warn`, `error`.
- `banner_path`
  Runtime path to the ASCII banner asset.

## `scan`

The `scan` section controls target selection, discovery, scope filtering, performance, and runtime behavior.

### Targets

- `targets`
  Explicit list of hosts to scan.
- `targets_file`
  Path to a file containing one target per line.

Behavior:

- if `targets` or `targets_file` is set, Snablr uses those targets
- if both are empty, Snablr attempts LDAP discovery unless disabled

### Credentials

- `username`
  SMB username, and LDAP username when `auth` is `password`
- `password`
  SMB password, and LDAP password when `auth` is `password`
- `smb_auth`
  SMB authentication mode. Use `password` (the default), `ntlm-hash`, or `kerberos`.
- `nt_hash`
  A precomputed 32-hex-character NT hash used only when `smb_auth` is `ntlm-hash`. LM hashes are not required. Password and NT hash inputs are mutually exclusive.
- `auth`
  LDAP discovery authentication mode. Use `password` by default, or `kerberos` for LDAP SASL/GSSAPI with an existing credential cache.
- `kerberos_ccache`
  Optional FILE credential cache path for LDAP or SMB Kerberos auth. If empty, Snablr reads `KRB5CCNAME`.
- `smb_hostname`
  Canonical SMB hostname used to construct `cifs/<hostname>` for SMB Kerberos when `smb_spn` is not set.
- `smb_spn`
  Explicit SMB Kerberos service principal, such as `cifs/fileserver.example.com`.
- `ldap_spn`
  Optional LDAP Kerberos service principal override, such as `ldap/DIRECTORY01.TEST.LOCAL`.

Committed configs should use placeholders, not real secrets.

Typical override pattern:

```bash
snablr scan --config examples/config.domain.yaml --user 'TEST\user' --pass 'REPLACE_ME'
```

For explicit NTLM-hash authentication:

```bash
snablr scan --targets FILE01.TEST.LOCAL --no-ldap --smb-auth ntlm-hash --username 'TEST\user' --nt-hash '<32-hex-characters>'
```

The hash is supplied directly to the existing NTLMv2 SMB backend and is not printed or included in findings.

For SMB Kerberos using an existing FILE ccache:

```bash
snablr scan --targets fileserver.example.com --no-ldap --smb-auth kerberos --kerberos-ccache /path/to/ccache --smb-hostname fileserver.example.com
```

SMB Kerberos requires a hostname or explicit `smb_spn` for IP targets, does not fall back to NTLM, and does not accept a password or NT hash in Kerberos mode.

Without credentials, scan as a null session (`--null-session`, `smb_auth: null`) or as a guest (`--guest`, `smb_auth: guest`; `--username` defaults to `Guest` and the password is empty):

```bash
snablr scan --targets-file hosts.txt --null-session
snablr scan --targets-file hosts.txt --guest --username nosuchuser
```

These modes need `--targets` or `--targets-file` (LDAP and DFS discovery need credentials) and skip the credential preflight, since one host refusing the logon says nothing about the others. Every share read this way is reported as a high, actionable "Share Readable Without Credentials" finding. When a host refuses to list its shares, which Windows does for null sessions, Snablr tries about a hundred common share names (Windows roles, NAS products, scanners, backups and common English and Norwegian share names). `--share-wordlist FILE` (`share_wordlist`, one name per line, `#` comments) replaces that list, and `--share` connects to the named shares only. Stealth mode does not guess unless `--share-wordlist` is given. A guest logon with a user name that exists (such as an enabled `Guest` account) is granted as a normal session; the finding records how the server granted it. Null sessions appear as ANONYMOUS LOGON (event 4624) in the target's security log.

### SharePoint

`--sharepoint URL` (repeatable or comma-separated; `sharepoint:` in config) scans self-hosted SharePoint sites through the REST API (`/_api`) with the same credentials as SMB: a password or NT hash over NTLM, Kerberos from a FILE ccache with `--smb-auth kerberos` (the ticket is for `HTTP/<host of the URL>`, so use host names, not addresses; `--smb-spn HTTP/...` overrides it), or anonymous requests with `--null-session`.

```bash
snablr scan --sharepoint http://intranet,http://intranet/sites/hr --username 'CORP\user' --password '<password>'
```

Each site and its subsites the account can see are scanned like shares: every document library is walked, files are read through their URL (only the beginning of oversized text files, as for SMB), and findings show the file's URL. `--sharepoint-versions N` (default 5, `0` for none) also reads the N most recent earlier versions of files that have version history, under SharePoint's own history URL (`/_vti_history/<id>/...`): secrets removed from a document often remain in an earlier version. Lists are read too: attachments of list items under their URL (`/Lists/<list>/Attachments/<id>/<file>`), and the text columns of custom, contact, task, announcement and similar lists as one CSV export per list, shown as the list's view URL with `?export=items.csv` (the link opens the list). A list with "Username"/"Password" columns therefore yields confirmed credentials row by row.

Each site is also checked for exposure: a site that answers without credentials is reported as "SharePoint Site Readable Anonymously" (high), also when the scanning account itself has no access to it (SharePoint does not serve its REST API to anonymous users by default, so such a site is reported but not walked). When the account may read permissions, sites and libraries/lists with their own permissions that grant more than limited access to Everyone, All Users (windows), NT AUTHORITY\Authenticated Users or Domain Users (directly or through a SharePoint group) are reported as "SharePoint Content Shared With Everyone" (review).

`--discover-sharepoint` finds SharePoint servers with the scan's domain credentials (a password or Kerberos for LDAP): host names from AD-integrated DNS records with SharePoint-like names (sharepoint, sp-*, intranet/intranett, portal, teams, mysite, samhandling, extranet/ekstranett, ...; records are listed and matched by name, so records ordinary users cannot read are found too), HTTP service principal names, and computers named or described as SharePoint servers. Each candidate is confirmed by an unauthenticated request that must return SharePoint's response headers (the version is logged), and each confirmed farm's search is asked for the site collections the account can see. A site reachable under several addresses is scanned once (site collections are compared by ID). Host names the scanning machine cannot resolve are resolved through the domain controller (`--dc`), also with the domain suffix for short names.

Without `--targets` or `--targets-file` the scan covers only SharePoint; no SMB hosts are resolved or discovered. Stealth mode sends a browser User-Agent and `--file-delay` paces the requests.

### LDAP Discovery

- `no_ldap`
  Disable LDAP discovery
- `domain`
  Manual domain override
- `dc`
  Manual domain controller override
- `base_dn`
  Manual LDAP search base override
- `discover_dfs`
  Enable DFS discovery so linked shares can be added to the pipeline
- `auth`
  LDAP authentication mode: `password` or `kerberos`
- `kerberos_ccache`
  Optional Kerberos FILE credential cache path for LDAP GSSAPI auth
- `ldap_spn`
  Optional LDAP service principal override for Kerberos auth

How LDAP discovery works:

1. Snablr checks for explicit targets
2. if none are present, it tries to detect domain context
3. it finds a domain controller or uses `dc`
4. it authenticates using password simple bind by default, or LDAP SASL/GSSAPI when `auth` is `kerberos`
5. in password mode, if the server requires stronger authentication or signing, it retries over LDAPS automatically
6. it queries LDAP for computer objects
7. it merges those discovered hosts into the target pipeline

Notes:

- Kerberos is opt-in and selected independently for LDAP (`auth`) and SMB (`smb_auth`)
- SMB Kerberos uses an existing FILE ccache and a usable hostname/SPN; it does not fall back to password or NTLM hash authentication
- Kerberos mode requires `kinit`, a valid FILE ccache, realm configuration, DNS, and time sync
- logs indicate which LDAP method was used so discovery behavior stays transparent during troubleshooting

### Share And Path Filters

- `share`
  Only scan these share names
- `exclude_share`
  Skip these share names
- `path`
  Only scan files under these share-relative path prefixes
- `exclude_path`
  Skip files under these path prefixes
- `max_depth`
  Maximum recursion depth during share walking

These filters are applied early during share selection and file walking so they reduce work before file scanning starts.

### Reachability

- `skip_reachability_check`
  Skip TCP `445` reachability testing
- `reachability_timeout_seconds`
  Timeout for SMB reachability checks
- `smb_timeout_seconds`
  Seconds a single SMB operation may make no progress before it is abandoned (default `60`, CLI `--smb-timeout`). Reads and directory listings only time out when no data arrives for this long, so slow but progressing transfers continue. After three consecutive timeouts the host is treated as unresponsive: its remaining work fails fast, the affected shares stay incomplete for `--resume`, and the scan continues with the next host

Recommended default:
- keep reachability enabled for larger scans to reduce wasted SMB connection attempts

### Planning

- `prioritize_ad_shares`
  Give extra planning priority to `SYSVOL` and `NETLOGON`
- `only_ad_shares`
  Restrict scanning to `SYSVOL` and `NETLOGON`

### Performance

- `worker_count`
  Number of file scanning workers

Special behavior:
- Defaults to `15` for SMB/file-server safety
- Higher values may improve scan speed but can put significant load on file servers
- `0` means adaptive CPU-based worker scaling when explicitly configured

- `max_file_size`
  Maximum file size Snablr will consider for scanning

Larger values increase coverage but also increase I/O and memory pressure.

### Runtime Control

- `profile`
  Explicit scan profile. Supported values are `default`, `validation`, and `aggressive`.

- `baseline`
  Path to a previous JSON result used for comparison during the current scan
- `seed_manifest`
  Path to a seeder manifest JSON file so the report can include seeded expected-versus-observed validation
- `validation_mode`
  Enable extra diagnostic tracking for skipped files, suppressed findings, downgraded findings, and validation metrics
- `max_scan_time`
  Maximum total scan time, for example `30m` or `2h`
- `resume`
  Resume from the authoritative SQLite scan database
- `force_rescan`
  Reinspect completed objects for this run

Resume behavior:

- file completion is keyed by path plus file metadata
- resumed scans reprocess files whose size or modified timestamp changed
- this avoids the earlier path-only skip behavior for changed files without adding heavy content hashing by default

### Assessment data and cleanup

Snablr automatically stores authoritative scan state in `snablr.db` in the selected output workspace. Use `scan.sqlite_state_file` only when an explicit database location is required. The database contains scan progress, findings, credentials, provenance, and resume metadata; protect it as a sensitive assessment artifact.

The default `scanned_targets_out` is `scanned_targets.txt` in the current directory. It is an assessment-sensitive target inventory and is written with restrictive file permissions. JSON/HTML reports, optional CSV/Markdown exports, and any `creds_out` file are written only to their configured paths; reports may contain findings and evidence, while `creds_out` is highly sensitive and may contain usable credential material. Snablr does not automatically delete these outputs. Temporary WIM/archive/SQLite workspaces and extracted artifacts are cleaned automatically; operator-provided Kerberos ccaches are external inputs and are not cleaned by Snablr.

### WIM requirements

WIM inspection requires the external `wimlib-imagex` executable. Snablr invokes it with bounded image/member/byte limits and reads the selected output locally. If it is unavailable, the WIM inspection is recorded as incomplete/retryable rather than treated as a successful content inspection. The current offline parser validates SAM+SYSTEM, modern SECURITY+SYSTEM, and current NTDS.DIT+SYSTEM bundles. SECURITY parsing uses the Vista-and-later PolEKList AES scheme and reports safe LSA-secret/cache metadata without emitting raw values. NTDS parsing reports current domain NT-hash counts without emitting raw hashes. Legacy pre-Vista LSA protection, NTDS password history, and supplemental/Kerberos credentials are not supported.

See [Roadmap](roadmap.md) for intentionally unimplemented artifact and discovery work.

### Scan Profiles

Profiles set predictable bounded-inspection behavior without requiring many ad hoc flags.

- `default`
  Balanced production profile. Recommended for everyday live-environment scans.
- `validation`
  Conservative review-oriented profile. Uses tighter archive and SQLite limits and enables validation diagnostics.
- `aggressive`
  Broader bounded-inspection profile. Still local-side and bounded, but allows larger archive and SQLite inspection limits.

Profile notes:

- profiles only tune existing bounded-inspection and diagnostics settings
- they do not add new detection families
- CLI flags still override the active profile for the current run
- the selected profile is recorded in console, JSON, and HTML output

## `archives`

The `archives` section controls limited archive inspection.

Phase 1 support is intentionally narrow:

- `.zip`
- `.tar`
- `.tar.gz`
- `.tgz`
- local in-process inspection using Go stdlib
- no nested archive traversal
- no password-protected archive support
- no extraction to disk during normal scanning

Example:

```yaml
archives:
  enabled: true
  auto_zip_max_size: 10485760
  allow_large_zips: false
  max_zip_size: 10485760
  auto_tar_max_size: 10485760
  allow_large_tars: false
  max_tar_size: 10485760
  max_members: 64
  max_member_bytes: 524288
  max_total_uncompressed_bytes: 4194304
  inspect_extensionless_text: true
```

Fields:

- `enabled`
  Enable limited `.zip` inspection.
- `auto_zip_max_size`
  Automatically inspect `.zip` files up to this size in bytes. Default: `10485760` (10 MB).
- `allow_large_zips`
  Permit `.zip` inspection above the automatic limit when `max_zip_size` allows it.
- `max_zip_size`
  Absolute maximum `.zip` size Snablr will inspect when large-zip inspection is enabled.
- `auto_tar_max_size`
  Automatically inspect `.tar`, `.tar.gz`, and `.tgz` files up to this size in bytes. Default: `10485760` (10 MB).
- `allow_large_tars`
  Permit tar-based archive inspection above the automatic limit when `max_tar_size` allows it.
- `max_tar_size`
  Absolute maximum tar-based archive size Snablr will inspect when larger tar inspection is enabled.
- `max_members`
  Maximum number of archive members inspected per supported archive.
- `max_member_bytes`
  Maximum uncompressed bytes read from any single member.
- `max_total_uncompressed_bytes`
  Maximum total uncompressed bytes read across inspected members in one archive.
- `inspect_extensionless_text`
  Inspect extensionless members when they look text-like.

Behavior:

- `.zip` files above the automatic limit are skipped by default
- tar-based archives above the automatic limit are skipped by default
- `.rar`, `.7z`, and similar formats remain skipped by default
- only text-like members are inspected
- nested archives are skipped
- remote scans never unpack archives on the target side; the outer file is read and inspected locally
- archive findings are reported with both the outer archive path and inner member path

## `wim`

The `wim` section controls limited offline WIM inspection.

Phase 1 support is intentionally narrow:

- `.wim` candidates only
- local inspection only after the outer file is copied/read locally
- targeted extraction only for selected deployment and credential-relevant paths
- no full image extraction

Example:

```yaml
wim:
  enabled: true
  auto_wim_max_size: 134217728
  allow_large_wims: false
  max_wim_size: 134217728
  deployment_images: true
  max_deployment_read_bytes: 268435456
  max_members: 8
  max_member_bytes: 1048576
  max_total_bytes: 4194304
  max_binary_artifacts: 8
  max_binary_bytes: 67108864
  max_sam_bytes: 33554432
  max_system_bytes: 67108864
  max_security_bytes: 67108864
  max_ntds_bytes: 536870912
  max_images: 4
```

Fields:

- `enabled`
  Enable bounded `.wim` inspection.
- `auto_wim_max_size`
  Automatically inspect `.wim` files up to this size in bytes.
- `allow_large_wims`
  Permit `.wim` inspection above the automatic limit when `max_wim_size` allows it.
- `max_wim_size`
  Absolute maximum `.wim` size Snablr will inspect.
- `deployment_images`
  Read Windows deployment images in place when they are not opened whole (larger than the WIM limits, or WIM inspection off as in `--stealth`). Deployment images are MDT LiteTouch boot images (`LiteTouchPE_*.wim`), WIMs in a WDS `RemoteInstall`/`REMINST` share or an MDT `DeploymentShare`, and images in an MDT `Captures` folder. MDT bakes `Bootstrap.ini`, with the deployment share account, into its boot images. Only the image header, its file list and the targeted members (deployment files, hives, interesting Office documents) are transferred, and no external tools are needed; XPRESS, LZX and uncompressed images are supported (not LZMS/ESD or split images). Windows installation media (`sources\boot.wim` on a software share) keeps the normal limits. In `--stealth` only deployment files (`Bootstrap.ini`, `CustomSettings.ini`, unattend, task sequences) are read, within 16 MiB per image.
- `max_deployment_read_bytes`
  Most bytes transferred from one deployment image read in place (default 256 MiB). A deployment image that cannot be read (over this budget, unsupported format, or not readable in place, as on SharePoint) is reported for review as `wim.deployment_image_not_inspected`.
- `max_members`
  Maximum number of targeted WIM members extracted for inspection.
- `max_member_bytes`
  Maximum bytes read from any single extracted WIM member.
- `max_total_bytes`
  Maximum total extracted bytes read across one WIM image.
- `max_binary_artifacts`
  Maximum number of binary Windows artifacts extracted from one WIM.
- `max_binary_bytes`
  Maximum total extracted binary bytes from one WIM.
- `max_sam_bytes`, `max_system_bytes`, `max_security_bytes`, `max_ntds_bytes`
  Per-artifact binary extraction limits.
- `max_images`
  Maximum WIM image indexes inspected.

CLI note:

- `snablr scan` also accepts `--wim-*` flags for all of these values
- explicit CLI WIM flags override config values for that run only

## `sqlite`

The `sqlite` section controls limited offline SQLite inspection.

Phase 1 support is intentionally narrow:

- `.sqlite`, `.sqlite3`, `.db`, and `.db3` candidates only
- SQLite header validation before inspection
- local read-only inspection only
- bounded schema and row sampling
- no live DB access
- no full-database dumping

Example:

```yaml
sqlite:
  enabled: true
  auto_db_max_size: 5242880
  allow_large_dbs: false
  max_db_size: 5242880
  max_tables: 8
  max_rows_per_table: 5
  max_cell_bytes: 256
  max_total_bytes: 16384
  max_interesting_columns: 4
```

Fields:

- `enabled`
  Turn SQLite inspection on or off.
- `auto_db_max_size`
  SQLite files at or below this size are inspected automatically.
- `allow_large_dbs`
  Allow inspection above the automatic limit when `max_db_size` is set high enough.
- `max_db_size`
  Absolute SQLite file size ceiling for inspection.
- `max_tables`
  Maximum number of interesting tables sampled from one database.
- `max_rows_per_table`
  Maximum number of sampled rows per interesting table.
- `max_cell_bytes`
  Maximum bytes read from one interesting cell value.
- `max_total_bytes`
  Maximum total bytes processed across all sampled SQLite cell values in one database.
- `max_interesting_columns`
  Maximum number of high-signal columns sampled per table.

Behavior notes:

- Snablr prioritizes table names such as `users`, `credentials`, `tokens`, `accounts`, `config`, and `settings`
- Snablr prioritizes column names such as `password`, `secret`, `token`, `api_key`, `connection_string`, and `dsn`
- placeholder-like values stay suppressed
- SQLite findings are reported with a combined path such as `app.db::users.password`
- remote scans never inspect SQLite on the target side; the database file is read and inspected locally

## `suppression`

The `suppression` section controls explicit allowlisting for known-benign findings in live environments.

Example:

```yaml
suppression:
  file: examples/suppressions.production.yaml
  sample_limit: 15
  rules:
    - id: allowlist-payroll-config-review
      description: Suppress reviewed payroll app findings in a known path family.
      reason: Known internal application config reviewed and accepted.
      enabled: true
      shares: [Finance]
      rule_ids: [content.password_assignment_indicators]
      path_prefixes: [Apps/Payroll/]
      path_contains: [internal-payroll]
```

Fields:

- `file`
  Optional external YAML overlay that contributes additional suppression rules.
- `sample_limit`
  Maximum number of suppressed sample findings to include in JSON and HTML summaries.
- `rules`
  Inline suppression rules.

Suppression rule fields:

- `id`
  Required stable identifier used in reports and audit summaries.
- `description`
  Optional operator-facing description.
- `reason`
  Required explanation of why the suppression exists.
- `enabled`
  Enables or disables the rule.
- `hosts`
  Match only findings from specific hosts.
- `shares`
  Match only findings from specific shares.
- `rule_ids`
  Match only findings from specific rule IDs.
- `categories`
  Match only findings from specific categories.
- `exact_paths`
  Match only an exact normalized finding path.
- `path_prefixes`
  Match a normalized finding path subtree.
- `path_contains`
  Match known application or deployment context fragments in the normalized finding path.
- `fingerprints`
  Match exact normalized finding fingerprints for stable cross-run allowlisting.
- `tags`
  Match findings carrying specific tags.

Matching behavior:

- match lists are ORed within a field
- different populated fields are ANDed together
- suppressed findings are hidden from the primary output, but they remain visible in a separate suppression summary
- suppression happens before correlation reporting so known-benign findings do not inflate access-path summaries

## `rules`

Example:

```yaml
rules:
  rules_directory: ""
  fail_on_invalid: false
```

Fields:

- `rules_directory`
  Optional override for rule loading
- `fail_on_invalid`
  Fail startup instead of warning when rule validation fails

If `rules_directory` is empty, Snablr loads:

- `configs/rules/default`
- `configs/rules/custom`

Recommended practice:

- keep shipped defaults in `configs/rules/default`
- keep organization-specific rules in `configs/rules/custom`

## `output`

Scan export modes are no longer configured here. `snablr scan` always uses
SQLite plus automatic RAW HTML unless `--no-outfile` is supplied. Finder owns
interpreted exports:

```bash
snablr find --db output/snablr.db --scan-id SCAN_ID \
  --html output/finder.html --json output/finder.json
```

Fields:

- `scanned_targets_out`
  Plain-text target audit path. This writes a stable `scanned_targets.txt`-style file showing which targets were discovered, reachable, and actually scanned.
- `pretty`
  Retained for compatibility with shared output configuration; scan exports do not use it.
### Output Format Behavior

Scan output format keys are retained only for compatibility with shared
configuration parsing. They do not enable scan exports. Use the scan's
automatic RAW HTML or Finder's `--html` and `--json` exports instead.

The live console and automatic RAW HTML are controlled by the scan lifecycle.
Finder controls interpreted HTML and JSON exports. `scanned_targets_out` is
the only retained scan-side output path setting.

## Realistic Example Profiles

### Basic Direct-Target Scan

File:
- `examples/config.basic.yaml`

Use it when:
- you want to scan one known host
- you want the automatic RAW HTML output immediately
- you do not need LDAP discovery

### Domain-Aware Scan

File:
- `examples/config.domain.yaml`

Use it when:
- you want LDAP discovery by default
- you want resumable scan databases for longer runs
- you want console, JSON, HTML, CSV, and Markdown output together

### Targeted Triage

File:
- `examples/config.targeted.yaml`

Use it when:
- you want to validate a high-value share quickly
- you want to limit work with share/path filters
- you want a narrower triage run instead of a broad environment sweep

### Production Live-Environment Scan

File:
- `examples/config.production.yaml`

Use it when:
- you want the recommended balanced production profile
- you want resumable JSON, HTML, CSV, and Markdown output
- you want a clean suppression overlay for reviewed benign findings

## CLI Override Examples

Override credentials:

```bash
snablr scan \
  --config examples/config.domain.yaml \
  --user 'DOMAIN\user' \
  --pass 'REPLACE_ME'
```

Export interpreted results with Finder:

```bash
snablr find --db output/snablr.db --scan-id SCAN_ID \
  --html output/basic.html --json output/basic.json
```

Override scope:

```bash
snablr scan \
  --config examples/config.targeted.yaml \
  --share Finance \
  --path Payroll/ \
  --exclude-path Payroll/Old/
```

Override discovery behavior:

```bash
snablr scan \
  --config examples/config.domain.yaml \
  --dc DIRECTORY01.TEST.LOCAL \
  --base-dn 'OU=Servers,DC=TEST,DC=LOCAL'
```

Override WIM inspection for one run:

```bash
snablr scan \
  --config examples/config.domain.yaml \
  --wim-allow-large \
  --wim-max-size 536870912 \
  --wim-max-member-bytes 2097152
```
