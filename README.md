# IIScream

IIScream is a standalone PowerShell script for Windows administrators assessing the December 2026 IIS, HTTP.sys, and ASP.NET vulnerabilities. Run it on a Windows client or server to see which fixes the local inventory supports, which KB to investigate or install, and which retained log entries warrant a closer look.

The script reads local inventory and logs and writes a self-contained HTML report. JSON is optional. The KB catalog and report renderer are embedded. The assessment requires no additional modules, online lookup, or test requests to web applications. Applying updates and restarting services remain operator decisions.

![Synthetic IIScream report showing one component below its fix level, one matching request record, and unavailable endpoint telemetry](docs/report-preview.png)

[Download the standalone script](https://raw.githubusercontent.com/shaarkys/iiscream/main/Invoke-IIScream.ps1) · [Download an example HTML report](https://raw.githubusercontent.com/shaarkys/iiscream/main/docs/example-report.html)

## Quick start

**Download with PowerShell.** On the Windows host you want to assess, open PowerShell in the folder where you want to save IIScream. `irm` is the built-in alias for `Invoke-RestMethod`. This command saves the current `main` version in that folder.

```powershell
irm -UseBasicParsing -Uri 'https://raw.githubusercontent.com/shaarkys/iiscream/main/Invoke-IIScream.ps1' -OutFile '.\Invoke-IIScream.ps1'
```

**Run the assessment.** Review the saved file, then run it from the same directory. Use a native 64-bit PowerShell on a 64-bit operating system. An elevated shell usually gives better access to the Security event log, IIS configuration, and servicing inventory.

```powershell
.\Invoke-IIScream.ps1
```

IIScream displays the proposed IIS and HTTPERR log directories first. Press **Enter** to accept, **E** to replace the list, or **S** to skip file logs and continue with Windows events. Open the HTML file at the path printed in the console. The default report covers the last 14 days and is saved under `Reports` beside the script.

The console shows the UTC log window, service states, each component's patch verdict, and any KB action that needs attention. Each selected directory gets a line with its coverage status, files read, records in the window, and direct matches. Each Windows event channel shows its event ID, query status, candidate events reviewed, and matches. In this example, IIScream read 12 files and found no direct match among the eligible records. An unreadable event channel appears separately with its coverage note.

```text
  Selected directories: 1 | Files read: 12 | Records in window: 8142
  Direct matching records: 0 | Files with matches: 0
  C:\inetpub\logs\LogFiles\W3SVC1 | Scanned | Files read: 12 | Records in window: 8142 | Matches: 0
```

If your organization requires signed or approved scripts, follow its usual review and execution process. To see the built-in parameter help, run `Get-Help .\Invoke-IIScream.ps1 -Full`.

## Usage examples

**Check why Windows reports a pending restart.** Run this on the host named in the report, preferably from an elevated native PowerShell session:

```powershell
.\Invoke-IIScream.ps1 -CheckRestart | Format-List
```

`PendingIndicators` lists the observed registry markers and `Reason` explains what they mean. `Pending` means at least one marker is present. `Clear` means all five checks completed with no marker. `Unknown` means no marker was confirmed and one or more checks could not be read. `-CheckRestart` reads the local registry without scanning logs or writing reports.

If the only marker is `PendingFileRenameOperations`, Windows has queued file moves, renames, or deletions for the next boot. IIScream keeps the queued paths out of its output. Run `pendmoves` from Microsoft Sysinternals locally on that host to see the affected file paths and operations. Identifying a KB or installer requires separate evidence, such as local update or installer history. [Microsoft Sysinternals PendMoves](https://learn.microsoft.com/en-us/sysinternals/downloads/pendmoves)

Several patch rows can show `PendingRestart` from the same host-wide signal. Coordinate any required restart with the server owner, then repeat the check and assessment. Full assessments show the markers and their explanations in the console, the HTML **Host context** section and the JSON `Restart` field.

**Save HTML and JSON to a different directory and examine 30 days.**

```powershell
.\Invoke-IIScream.ps1 -Days 30 -ReportDirectory 'D:\Security Reports' -Json
```

**Read archived logs for a specific time window.** Supply the end time with a UTC offset. The window applies to log analysis. The patch assessment always describes the machine running the script at collection time. Keep that distinction in mind when examining logs copied from another host.

```powershell
.\Invoke-IIScream.ps1 -Days 3 -EndTime '2026-12-11T00:00:00Z' `
    -LogPath 'D:\Archive\IIS', 'D:\Archive\HTTPERR'
```

**Collect unattended with explicit filenames.** Supplying `-JsonPath` enables JSON automatically. Use `-OverwriteReports` only when you intend to replace existing reports at those paths.

```powershell
.\Invoke-IIScream.ps1 -NonInteractive `
    -HtmlPath 'D:\Reports\iis-latest.html' -JsonPath 'D:\Reports\iis-latest.json' `
    -OverwriteReports
```

| Option | Behavior |
| --- | --- |
| `-LogPath` | Accepts one or more literal directories. An empty list uses discovery. A configured share is read under the current identity. |
| `-Days`, `-EndTime` | Select the UTC window for file logs and Windows events. The start is included and the end is excluded. Defaults are 14 days ending now. |
| `-StartTime` | Set an explicit inclusive start, for example `'2026-12-03T00:00:00Z'`. Use instead of `-Days`. |
| `-AllRetained` | Check all available supported records before `-EndTime` (now by default). Mutually exclusive with `-Days` and `-StartTime`. |
| `-ReportDirectory` | Base directory for generated filenames and relative output paths. |
| `-HtmlPath`, `-JsonPath` | Set a filename under the base directory or an absolute path for each format. |
| `-Json` | Save JSON alongside the default HTML report. |
| `-NonInteractive` | Accept the proposed directories without prompting. |
| `-PassThru` | Also return the assessment object, including its `ReportFiles` paths, to the pipeline. |
| `-CheckRestart` | Run only the local restart check and return its status, indicator names, explanations, and guidance for a pending file queue. |
| `-OverwriteReports` | Permit replacement of existing output files. |

To set persistent defaults for your own copy, edit the marked parameter block near the top of the script. Command-line values override those defaults.

## Coverage and KB selection

The embedded catalog is a **December 10, 2026 snapshot**. It covers the Windows 10, Windows 11, and Windows Server 2016, 2019, 2022 and 2025 product combinations listed for these advisories. Applicability varies by CVE, architecture, Windows build, servicing channel and installed .NET Framework version. Check Microsoft's current advisory before deploying an update, especially on an unlisted platform or where supersedence is uncertain. [Microsoft December 2026 bulletin](https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec)

| Advisory | Component | What the assessment checks |
| --- | --- | --- |
| [CVE-2026-145705 · IIS2Bleed](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) | HTTP.sys | Applicable Windows fix and OS build. Services outside IIS can also use HTTP.sys. |
| [CVE-2026-142748 · NemesIIS](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) | ASP.NET on .NET Framework | Installed Framework 3.5 and 4.x families and applicable System.Web.dll versions. |
| [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) | IIS | Applicable December 10 out-of-band update, including documented Hotpatch alternatives. |

On Windows Server 2022, for example, build `20348.6016` meets the December 8 HTTP.sys threshold. The IIS out-of-band fix is `KB5143584` at build `20348.6019`. A host can therefore have the HTTP.sys fix and still need the IIS update. ASP.NET has its own check against the installed Framework family. [Microsoft IIS guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) · [Microsoft .NET Framework update tables](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update)

On Windows 11 26H1, the published .NET Framework 3.5 file manifest verifies only the x64 payload. An ARM64 host with 3.5 installed receives `NotInCatalog`. On x64, an additional runtime copy outside the package manifest needs independent verification. [KB5138063 file manifest](https://download.microsoft.com/download/2a8de26d-d20b-44d1-a339-5bace63fc0ca/5138063.csv)

On Windows Server 2025 x64, Hotpatch build `26100.33919` includes the HTTP.sys fix. The IIS Hotpatch follows at `26100.33922`. For an exact Hotpatch build, IIScream follows the package-specific restart instructions. Microsoft says the client and server IIS Hotpatch packages take effect without restarting. Separate pending servicing work may still require a restart. [HTTP.sys replacement KB5143439](https://support.microsoft.com/help/5143439) · [Client IIS Hotpatch KB5143587](https://support.microsoft.com/help/5143587) · [Server IIS Hotpatch KB5143588](https://support.microsoft.com/help/5143588)

## Reading the report

### Choose the investigation window

The first two advisories were published on December 8, 2026. On December 10 Microsoft reported active exploitation of the separate IIS vulnerability. These dates describe what was public. The first request against an individual server could be earlier. The default 14-day window on December 11 already reaches back to November 27. For a repeatable assessment, use a fixed start so evidence from early December stays in scope on later runs. [CERT-EU advisory chronology](https://www.cert.europa.eu/publications/security-advisories/2026-024) · [Microsoft IIS advisory](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)

```powershell
# Initial review from five days before the December 8 disclosures through now
.\Invoke-IIScream.ps1 -StartTime '2026-12-03T00:00:00Z'

# Extend the investigation to earlier retained history
.\Invoke-IIScream.ps1 -AllRetained
```

Five days is a triage choice. For an exposed host with an uncertain patch date, a suspicious finding, or reason to suspect earlier access, review all retained history and continue through remediation to look for persistence. The HTML report gives the first and last observed in-window records per directory and the oldest available event per channel when readable. Gaps can exist between those times. Long runs can take substantially more time. Request older logs from the proxy, WAF, SIEM or backups if local retention ends too soon. Supply restored, uncompressed IIS or HTTPERR logs through `-LogPath`; the Windows event checks query the machine running the script.

### Read the forensic signals on a shared host

Start with the observed counts. The report separates IIS request records, HTTPERR records, and Windows events. Each contributing directory shows how many records fell in the window, how many lacked a usable request path, and how many distinct records matched a direct rule, and which rules matched there. One record can match multiple rules. For HTTPERR rows without a path, the report counts recognized reason phrases. For example, `Timer_ConnectionIdle` records an idle connection timeout. `Unknown` means the collector could not identify a documented reason. Neither count establishes exploitation. [Microsoft HTTPERR reason definitions](https://learn.microsoft.com/en-us/windows/win32/http/types-of-errors-logged-by-the-http-server-api)

An exact match to a local IIS log directory can supply the **currently configured** site ID, site name, application count and known pools. Separately selected nested site directories get their own counts. If a configured directory includes logs read from an unselected subdirectory, IIScream leaves the combined totals unattributed. A directory can contain historical or imported logs, and several applications can share a pool. Central logs, unmatched archives and host-wide HTTPERR records do not establish which application handled a request.

For a positive request, open the listed file at the line and UTC time shown. The report describes the matched path characteristic and available status or protocol. A positive Windows event gives its channel, event ID, record ID and observed process pair or Defender signal. The report compares up to ten saved request examples per direct rule with up to three saved events per signal and lists examples within five minutes on either side. Proximity alone cannot link an event to a request. With restored logs, the local event channel can even belong to a different host. Unmatched rules are collapsed in HTML so collection gaps remain visible without reading hypothetical incident instructions.

### AD FS event evidence

Run IIScream on each federation server. The normal assessment detects the local `adfssrv` service and checks retained logs even if the service is stopped. It uses the same UTC window as the IIS checks. A host running only IIS or Web Application Proxy may rely on a separate federation server. Each report covers the node where it was run.

| Channel and provider | Event ID | What the report does with it |
| --- | --- | --- |
| Security / AD FS Auditing | **515** | Prioritizes a correct password supplied for an account already in extranet lockout. Verify the attempt with the account owner. The record leaves the sign-in and token outcome unknown. |
| Security / AD FS Auditing | **512** | Flags a sign-in attempt allowed to proceed during lockout. Compare the configured lockout mode with the intended policy. |
| Security / AD FS Auditing | **516**, **1210** | Flags lockout records. Repeated bad passwords can come from guessing, user retries or a client with stale credentials. Several events can describe one account. Log-only mode can generate lockout events. |
| Security / AD FS Auditing | 1203 | Counts failed fresh-credential validations as context. |
| AD FS/Admin / AD FS | 364 | Counts passive federation request errors as context. Configuration or application problems can generate this event. |

Open **Forensic signals** for the count and up to three examples per flagged event type. Each example includes UTC time, event ID, channel record ID and the reason it was flagged. Use that record ID in Event Viewer on the same node to identify the account and examine the original details. IIScream excludes account names, IP addresses, claims, tokens and raw federation messages from its AD FS output. In JSON, the per-ID totals are under `EventLogs.Coverage[].EventCounts` and the examples under `EventLogs.Findings[].RecordEvidence`.

An unavailable channel or provider, disabled auditing, differences between AD FS versions, and limited retention can all reduce visibility. The script reports its read results and leaves audit settings alone. These checks cover selected lockout and failure events. They cannot establish token issuance, access to a relying party, or exploitation of an IIS vulnerability. [Microsoft lockout event definitions](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/operations/configure-ad-fs-extranet-smart-lockout-protection) · [Microsoft AD FS logging guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/troubleshooting/ad-fs-tshoot-logging)

### Interpret a request finding

Read **matches** first. **Eligible** counts records with the fields the rule needs. **Ineligible** counts records in that rule's scope that lacked usable fields. **Partial** describes coverage. Open a match's original file and line locally, identify the site and application pool, and align its UTC timestamp with proxy, application and endpoint records. A shared proxy address can represent many users.

| Rule | What a match tells you | What to check next |
| --- | --- | --- |
| `NemesIis` | The logged path to an ASP.NET endpoint contained one of the unusual patterns this rule recognizes. Normalization can hide the original path, and legitimate requests can match. | Compare the original edge request with the IIS record. Check EDR or process creation logs for unexpected children of the site's `w3wp.exe`, and compare newly written application files with deployment records. |
| `ShortName404` | The server logged a request resembling the short filename of `web.config` and returned 404. This can be reconnaissance or routine scanning. | Check nearby responses for the same site and logged client. A 206 is partial content and is also common with media downloads. Inspect the resource, protocol if logged, and response size if available. Request logs alone cannot establish what bytes were returned. |
| `ShortName206` / `ShortNameSequence` | A 206 on the short-name path is a direct lead. A later 206 correlated with a short-name 404 is context and can involve a different resource. | Check file/line locators, the proxy's client mapping, and endpoint activity. Use the rows' timestamps to separate the two requests. |
| `FormsPath` | A successful ASP.NET request with an unusual path and an empty logged username met the heuristic. IIS may log an empty username even when the application authenticated the user. | Verify Forms authentication and the access policy on that endpoint. Check application audit records for the identity and the operation actually performed. |

Preserve original IIS, HTTPERR, proxy/WAF and endpoint evidence under restricted access. An application-pool process starting an unexpected shell, an unexplained web-root file change, or a corresponding endpoint detection warrants incident response. Review the process tree, file owner and deployment timeline before attributing the activity. [CERT-EU hunting guidance](https://www.cert.europa.eu/publications/security-advisories/2026-024) · [Microsoft investigation guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)

### Scope and rotate exposed keys

1. Identify servers reachable from untrusted networks before patching, including through another site on the same host. CERT-EU recommends compromise checks and post-patch rotation on those servers even with zero hunting matches. Inventory all sites and application pools on each host. Scope ASP.NET machine keys, nodes sharing those keys, and passwords or other secrets stored in `web.config` or readable by the pools. Include servers of uncertain prior reachability in the rotation plan until you can verify their exposure. Microsoft also directs responders to investigate and rotate any compromised keys. [CERT-EU recommendations](https://www.cert.europa.eu/publications/security-advisories/2026-024) · [Microsoft incident guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)
2. Preserve evidence and contain suspected compromise. Apply applicable Windows, .NET and application fixes. Establish a trusted host and deployment path before introducing replacement secrets.
3. Inventory explicit and auto-generated machine keys with the application owner. For a farm sharing explicit keys, generate fresh validation and decryption keys securely and deploy the same new pair across **all nodes of that application** in a coordinated change. Follow the vendor's procedure for auto-generated keys and packaged applications. Keep key material out of tickets, command transcripts and reports. [Microsoft machine-key rotation guidance](https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/)
4. Plan for reauthentication, invalidated ViewState and the recovery or migration of data encrypted under old keys. Rotate any exposed database passwords, API credentials or other application-readable secrets at their issuing systems, update their consumers and revoke the old credentials. Test sign-in, postbacks, cross-node requests and access to protected data, then monitor for renewed activity.

In file-log coverage, **No logs - no evidence** (`NoLogs` in JSON) means IIScream enumerated the directory and found no recognized IIS or HTTPERR logs. **Empty logs - no evidence** (`NoLogRecords`) means it read recognized files containing no records. **No records in the selected window** (`NoRecordsInWindow`) means it found timestamped records outside that interval. Missing, unreadable, or unsupported sources retain a coverage warning.

`NotListedAffected` means Microsoft omits the identified product from the affected-product list for that advisory. IIScream uses it for the HTTP.sys row on Windows 10 1607 and Windows Server 2016, including Server Core. Their IIS and ASP.NET rows are assessed separately. Unknown platforms still need verification.

- **Patch status.** Start with `BelowFix` and its recommended KB. Follow up on `PendingRestart`, `Unknown`, or `NotInCatalog` using the linked advisory and your update inventory. `Fixed` describes current servicing evidence for that component. Service and hosting-feature details help you assess whether an application was exposed.
- **File-log leads.** IIScream examines recognized IIS W3C and HTTPERR text logs. The headline counts distinct files and records that match a direct rule, with file, line, and UTC timestamp examples. The `ShortNameSequence` rule lists a short-name 404 followed by a 206 as context. Ordinary partial-content responses can appear in these sequences. A record can match several direct rules.
- **Endpoint leads.** Where available, IIScream checks Security 4688 and Sysmon 1 for selected IIS worker child processes, and Defender 1116 for relevant detections. Preserve and correlate the original evidence before drawing conclusions. [CERT-EU detection guidance](https://www.cert.europa.eu/publications/security-advisories/2026-024)
- **Coverage gaps.** Missing fields, inaccessible channels, unsupported formats, and retention limits affect what can be assessed. The file scan reports skipped rotation or archive suffixes on recognized log names, such as `.log.bak`, `.log.1`, and `.log.gz`. Other log filenames may fall outside the scan. Zero matches cannot rule out earlier compromise. If the host or its application secrets may have been exposed, follow your incident-response process. [Microsoft guidance for suspected compromise](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)

Reports can contain hostnames, patch levels, local or share paths, and security findings. Store them in an access-controlled location. Use synthetic data or redact those details before sharing an issue or attaching a report.

## Compatibility and contributions

IIScream has been tested with synthetic data on Windows PowerShell 5.1 and PowerShell 7.7. PowerShell 5.0 received a static syntax check. Live IIS collection, exact 5.0 runtime behavior, and individual Windows configurations still require independent validation.

Independent testing, forks, and improvements are welcome. For a reproducible issue, include the Windows release and architecture, PowerShell version, relevant CVE or log rule, and the expected and observed behavior using a sanitized example.

## AI disclosure, license and responsibility

IIScream and its documentation were prepared with assistance from OpenAI AI models. Review the script and validate its results in your environment before relying on them for patching or incident response.

Anyone may test, copy, modify, fork, and redistribute IIScream under the MIT License. Retain the copyright and permission notice when sharing copies or substantial portions.

IIScream is provided as is, without warranty. You use the script and act on its results at your own risk. To the extent permitted by applicable law, the author and copyright holders accept no responsibility for damage, loss, or other liability arising from its use. [Full MIT License](LICENSE)
