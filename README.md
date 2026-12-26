# KameKi

Authenticated vulnerability assessment that tells you when it failed.

KameKi is a single bash script that runs a full credentialed vulnerability
assessment against a Windows or mixed estate, and then audits its own work.
It reports not just what it found, but how much of the assessment was
actually authenticated, which is the one number commercial scanners do not
put on the summary page.

---

## Why this exists

A scan configured as "authenticated" can silently fall back to
unauthenticated banner checks. The login succeeds, the report fills with
several thousand version-string observations, and patch level is never
examined. The output looks complete. It is not.

This failure mode is invisible in every vendor summary page I have seen. It
shows up only if you count findings by detection method, which nobody does,
because no tool surfaces it.

A real example, from a commercial scan of a 322 host estate, configured as
authenticated:

```
  breadth   67.4%  ███████████████████░░░░░░░░░   hosts where credentials took effect
  depth      1.01  █░░░░░░░░░░░░░░░░░░░░░░░░░░░   authenticated findings per such host
```

Credentials worked on two thirds of the estate. They then produced one
trivial finding per host. Of 7,002 findings, 6,511 were remote banner
checks and 220 were authenticated. The entire report contained 38 unique
CVEs, none newer than six years old, on a production estate.

Nothing in that report said so. You had to parse it to find out.

KameKi measures this about itself, during the run, and says so at the top
of its own report.

---

## What it does

**Four tools, no server.** `nmap` for reachability and vulnerability
scripts, `nxc` (NetExec) for everything authenticated, `python3` for the
Windows patch engine, `jq` for the JSON. Nothing to install as a service, no
database, no multi-gigabyte feed, no daemon to keep running.

Windows patch level comes from Microsoft's own published data: per CVE, the
exact OS build that fixes it, compared against the build the host reports.
See [Windows patch level](#windows-patch-level).

**Always:**

- Active Directory: ADCS (ESC1 to ESC8), Kerberoasting, AS-REP roasting,
  delegation, LDAP signing and channel binding, machine account quota,
  accounts with password not required, credentials in user descriptions
- Exploit modules: ms17-010, zerologon, petitpotam, nopac, smbghost,
  printnightmare, spooler, webdav, coerce_plus
- Configuration: password policy, local administrators, writable shares,
  Group Policy Preferences credential exposure, LAPS, endpoint protection,
  configuration baseline
- SMB posture: signing, SMBv1, null sessions
- TLS via testssl.sh, or nmap ssl scripts as fallback
- Web applications via nuclei
- Linux: package inventory, kernel, sudo rights, SUID binaries, EOL distro
- SNMP default community strings
- CISA KEV correlation, so you know which findings are under active
  exploitation right now
- Attack path derivation, correlating findings the way a pentester would
- Per host risk scoring, 0 to 1000
- Explicit coverage reporting for every host that was not assessed

**And it provisions itself, including offline.**

---

## Install

### With internet

```bash
git clone https://github.com/CyberKareem/KameKi
cd KameKi
chmod +x kameki.sh
sudo ./kameki.sh install
```

That installs nmap, NetExec, nuclei and its templates, WES-NG with
definitions, testssl.sh, onesixtyone, the KEV catalogue and the Microsoft
patch data. One command, no manual steps.

`kameki_msrc.py` must stay next to `kameki.sh`; the clone puts it there and
`bundle` carries it along. `./kameki.sh doctor` says so plainly when it is
missing, and fetches it if it can.

Verify:

```bash
./kameki.sh doctor
```

You want the `MSRC data` line showing a month range.

### Without internet

Restricted networks frequently block the package CDNs, Docker Hub, external
DNS, or simply time out on large transfers. Build a portable bundle where
internet works, then carry it in.

The outer archive is gzip, deliberately. It used to be zstd, which is smaller
but is itself one of the packages a filtering proxy will stop you installing —
and the bundle shipping zstd's own `.deb` inside is no help when you need zstd
to open the bundle to reach it. `install --bundle` still accepts the older
`.tar.zst` bundles.

```bash
# on a machine with internet, after a full install
./kameki.sh bundle
```

Produces `kameki-bundle-<date>.tar.gz`, a few hundred MB. It contains the
python wheels, system packages, the nuclei binary and templates,
testssl.sh, WES-NG definitions, the KEV catalogue and the compiled Microsoft
patch table.

On the target machine:

```bash
sudo ./kameki.sh install --bundle kameki-bundle-2026-09-23.tar.gz
```

No network access required. This also pins the data version for the
engagement, which is better evidence practice than data that syncs
differently on every run. Every source is listed in the report with its URL,
release date, fetch time, size and SHA-256.

---

## Usage

### Input files

All in the working directory.

| File | Contents | Required |
| --- | --- | --- |
| `targets.txt` | one IP or hostname per line | yes |
| `user.txt` | Windows account(s), one per line | yes |
| `pass.txt` | password(s), one per line | yes |
| `ssh-user.txt` | Linux account | optional |
| `ssh-pass.txt` | Linux password | optional |

```bash
cat > targets.txt << 'EOF'
198.51.100.20
198.51.100.21
198.51.100.22
EOF

echo 'CORP\svc_scan'  > user.txt
echo 'ThePassword'    > pass.txt

chmod 600 user.txt pass.txt
```

### Preflight, do not skip this

```bash
./kameki.sh preflight
```

Credential format is the most common reason an authenticated scan quietly
becomes unauthenticated. Preflight reads the domain off one host's SMB
banner, derives the plausible formats, and tries each against that single
host:

```
    CORP\svc_scan                      success (admin)
    corp.local\svc_scan                failed  STATUS_LOGON_FAILURE
    svc_scan@corp.local                success
    remote command execution           works
```

At most a handful of failed logins against one host, so no estate-wide
lockout risk. It offers to write the working format back into `user.txt`.

It also tests remote command execution separately, because that fails
independently of login and is what WES-NG depends on. Where EDR blocks it,
the MSRC comparison still works: it reads the build and revision from one
registry key over SMB rather than shelling out, so patch level survives a
host that refuses command execution.

### Run

```bash
./kameki.sh run
```

```bash
PROFILE=deep JOBS=24 ./kameki.sh run    # all 65535 ports, more workers
RESUME=1 ./kameki.sh run                # continue after an interruption
```

For 100 hosts on `standard`, expect 3 to 6 hours. Check progress at the one
hour mark rather than in the morning.

Watch for the self check near the end:

```
── Self check ──
[+] authentication depth 24.30 findings per authenticated host
```

If it reports `shallow` or `none`, stop and diagnose. Do not deliver.

### Cleanup

```bash
./kameki.sh cleanup
```

Shreds credential files, removes Kerberos tickets and captured hashes from
the evidence folder, strips licence keys and registered owner names out of
systeminfo dumps, scrubs passwords from shell history, and asks per folder
whether to delete evidence.

```bash
./kameki.sh cleanup --keep-evidence   # skip deletion prompts
./kameki.sh cleanup --purge           # also remove installed tooling
```

Copy the evidence folder to your own storage before running this if you
need it for reporting or a retest.

---

## Subcommands

| Command | Purpose |
| --- | --- |
| `install` | install every dependency, needs internet |
| `install --bundle F` | install from an offline bundle |
| `bundle` | build an offline bundle for transport |
| `doctor` | diagnose tools, feed, credentials, permissions, network position |
| `preflight` | find the working credential format without a spray |
| `run` | run the assessment, this is the default |
| `cleanup` | shred credentials and remove artifacts |

## Configuration

Environment variables, all optional.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROFILE` | `standard` | `quick` (top 1000 ports), `standard` (top 5000), `deep` (all 65535) |
| `JOBS` | `16` | parallel workers |
| `NXC_THREADS` | `32` | NetExec internal threads |
| `NMAP_RATE` | `2000` | minimum packet rate |
| `HOST_TIMEOUT` | `20m` | per host nmap timeout |
| `DEPTH_WARN` | `3` | authenticated findings per host below which the self check warns |
| `RESUME` | `0` | set to `1` to skip completed stages |
| `MSRC_MONTHS` | `6` | months of Microsoft patch data to compile |
| `ORG` | empty | the client name on the deliverable covers. Without it the run produces its own report and evidence and tells you how to build the four files afterwards |
| `LABEL` | `Infrastructure` | the engagement label a client reads, e.g. `January 2026` or `Data Centre`. It is the `<Label>` in every filename below and the words after the client's name on the cover |
| `REPORT` | `1` | set `0` to skip the deliverables entirely |
| `KEEP_EVIDENCE` | `0` | set `1` to retain the raw evidence and the markdown report |
| `KAMEKI_BRANDING` | empty | JSON file with your firm, contact address, logo and colours |
| `KAMEKI_EXPECTED` | empty | per-engagement reconciliation assertions |
| `EXPECT` | empty | which key in those assertions this run is. Without it nothing is reconciled, and the deliverables say so rather than claiming a pass |
| `KAMEKI_PRIOR_CLIENTS` | empty | identifiers of past engagements, so prose written against them is stripped |
| `MIN_AUTH_PCT` | `1` | floor for credentialed coverage, as a percentage of live hosts. Below it the run fails the coverage gate and exits 3. Set `0` when an unauthenticated sweep is what you actually want |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | the run completed |
| `1` | it could not start: missing core tool, not root, bad scope file |
| `3` | it ran, but credentialed coverage fell below `MIN_AUTH_PCT` |

Exit 3 still writes the report and the evidence. A failed coverage gate is a
result worth keeping, not a crash — but this tool exists to produce an
*authenticated* assessment, and a run that authenticated nowhere should be
detectable by whatever called it rather than reading downstream as a clean
estate. `credentialed-coverage-gap.txt` names each host that refused the
account and the status code behind it, which is what an assessor needs to
document rather than omit.

---

## Machine assisted analysis (optional)

KameKi can annotate its findings with a language model through any
OpenAI compatible `/v1/chat/completions` endpoint: Ollama, vLLM, LM Studio,
llama.cpp server.

```bash
LLM_ENDPOINT=http://localhost:11434/v1 \
LLM_MODEL=qwen2.5:72b \
./kameki.sh run
```

It does three things:

**False positive triage.** The highest value use. WES-NG does not model
cumulative update supersedence, so fully patched hosts get flagged. The
model reasons over the OS build, UBR and installed hotfix list, which no
rule in the script can do, and classifies each claim as likely false
positive, likely genuine, or uncertain.

**Executive narrative.** Fed the metrics only, never raw findings, so the
hallucination surface stays small. If authentication depth was low it is
instructed to say so plainly rather than soften it.

**Extended attack path analysis.** Chains beyond the rules hardcoded in the
correlation stage.

### Safety design

These constraints are deliberate and not configurable away casually.

**Local endpoints only, by default.** Scan output contains the client's
internal addresses, hostnames, patch state and directory structure. Sending
that to a third party processor is very likely outside your engagement
terms. Non-private addresses are refused unless `LLM_ALLOW_EXTERNAL=1` is
set explicitly, and the run warns loudly when it is.

**The model cannot create findings.** Every prompt constrains output to
identifiers supplied in the input, and the script validates the response
against that input before using it. A CVE the model invents is discarded
before it reaches the report.

**The deterministic report comes first.** Sections 1 through 11 are produced
without any model involvement and reproduce identically on a rerun. Model
output is section 11B, separately marked, with a note that it does not
reproduce. An auditor needs a report that regenerates the same way twice.

**Responses are cached by content hash.** A rerun on the same data does not
re-query and does not drift.

| Variable | Default | Meaning |
| --- | --- | --- |
| `LLM_ENDPOINT` | empty | OpenAI compatible base URL, empty disables the layer |
| `LLM_MODEL` | empty | model identifier |
| `LLM_KEY` | empty | bearer token, usually unused locally |
| `LLM_ALLOW_EXTERNAL` | `0` | set to `1` to permit non-private endpoints |
| `LLM_MAX_CALLS` | `60` | hard ceiling on requests per run |
| `LLM_TIMEOUT` | `120` | per request timeout, seconds |

---

## The four deliverables

kameKi's own report is a working document. It argues with itself, names the
evidence file behind every number, and is meant to be read by whoever ran the
scan. What a client receives is a different artefact, and producing it by hand
is how the two drift apart.

```bash
ORG='Acme Bank' sudo ./kameki.sh run
```

ends with four files:

| File | What it is |
| --- | --- |
| `<Org>-VA-<Label>-Executive-Vrms-<stamp>.pdf` | statistics, severity split, highest-risk assets, coverage |
| `<Org>-VA-<Label>-Vulnerability-Summary-<stamp>.pdf` | per-host risk, services and ports, top findings |
| `<Org>-VA-<Label>-Vulnerability-Assessment-<stamp>.pdf` | every finding in full, each naming its evidence |
| `<Org>-VA-<Label>-Remediation-<stamp>.xlsx` | remediation detail, per-host worksheet, asset summary, CVE inventory |

Build them later from evidence you already have:

```bash
./kameki.sh report --raw kameki-raw-2026-01-02 --org 'Acme Bank'
```

`--org` names the client, `--label` names the engagement and `--out` chooses
the directory. A relative `--out` is taken from where you are standing, not
from where kameKi is installed. The output directory's name reaches nothing a
client sees; only `--label` does.

Counts are **material only**. A finding that describes a weakness is counted;
an inventory row recording that a port answered, and a coverage statement
recording where the assessment could not reach, are rolled up in their own
tables instead. On one engagement that was 42 findings inside 659 rows, and
reporting all 659 buried a High under hundreds of "a port answered".

## External assessment

```bash
sudo ./kameki.sh external --org 'Acme Bank' --scope scope.txt \
     --authorization ENG-2026-114 --http-rate 25 \
     --branding ~/kameki-branding/branding.json --keep-evidence
```

Everything that matters is a flag. `sudo` on a default Debian sudoers refuses
`-E` with *"preserving the entire environment is not supported"* and then drops
every variable, so `ORG=... EXT_HTTP_RATE=25 sudo -E ./kameki.sh external` loses
both: `ORG` fails loudly because it is required, and the rate limit fails
**silently** and the run goes out at the default. If you prefer the variables,
the portable form is `sudo env ORG=... EXT_HTTP_RATE=25 ./kameki.sh external`.
The header prints the effective rates before anything is probed, for exactly
this reason.

`scope.txt` holds domains, hostnames, addresses or networks, one per line. The
run ends with the same four files a credentialed internal run produces.

The port sweep is a **CONNECT** scan by default, and the scan type is written
into `engagement.txt` so the report can say which one ran. `--syn` is faster
over 65535 ports, but it needs a raw socket, and on a NAT'd virtual interface —
WSL2, and some VM networking — the reply can fail to reach that socket. Every
port then reads as filtered, which is a live estate reported as not responding:
the one mistake this tool exists to prevent. If you take the speed, confirm one
known-open port answers before you trust an all-quiet result.

**A domain in scope does not put its addresses in scope.** A published name
routinely resolves to a CDN edge, a SaaS tenant or a shared host the client
neither owns nor can authorise, so Stage E1 is a gate: an address is probed only
where you declared it, as a literal host or inside a declared network. Everything
resolving outside that is recorded in `third-party.txt` with a reason and
appears in the report as a coverage statement, never as a host that was checked
and found clean. The gate fails closed on anything it cannot parse.

**Comprehensive by default.** Full port range, the whole nuclei template set,
content discovery and screenshots. That makes being blocked part way the normal
case rather than the exception, so every stage carries a canary — a URL that
answered 200 before it began, rechecked after — and `check-state.txt` records per
asset whether each check ended done, blocked, rate-limited or timed out. Nothing
can report "no administrative path was found" when what happened was "a control
stopped us after fifty requests". A comprehensive run refuses to start without
`--authorization`, which is written into the evidence beside the findings.
`--safe` drops content discovery and the informational templates and needs no
reference.

| variable | default | |
| --- | --- | --- |
| `EXT_PORTS` | `1-65535` | naabu port specification |
| `EXT_RATE` | `1000` | packets per second |
| `EXT_HTTP_RATE` | `50` | HTTP requests per second, the knob to turn first when a perimeter starts refusing |
| `EXT_MAX_ASSETS` | `2000` | ceiling on discovered names; the overflow is reported as a coverage gap, not dropped |
| `EXT_MAX_INSCOPE` | `1024` | ceiling on addresses probed |
| `EXT_WORDLIST` | `wordlists/content.txt` | 89 high-signal paths; point it at seclists when the engagement can absorb it |
| `EXT_CONTENT` | `1` | `0` disables content discovery |
| `EXT_ORIGIN_PROBE` | `1` | compare each CDN-fronted name's origin against the edge |

Credentials are optional and most external estates expose nothing that accepts
them. Where SMB, WinRM or SSH answers from the internet and `--user`/`--pass` are
given, the same NetExec collection runs; `--http-auth` applies a Basic, Bearer or
NTLM header to the HTTP probes; `--cloud aws:<profile>` runs a read-only posture
audit through Prowler or ScoutSuite. Credentials accepted from the internet are
reported as a finding in their own right, whatever the session then showed. Where
none are supplied, every host answering those protocols is recorded as **not
assessed** for patch state and configuration — the statement an unauthenticated
external report most needs to make.

**It is not an ASV scan.** PCI DSS v4.0.1 requirement 11.3.2 external scans must
be performed by a PCI SSC Approved Scanning Vendor, and nothing here satisfies
that however good the output. Its use is 11.3.1 internal scanning, your own
pre-ASV hygiene pass, and input to 11.4 penetration-test scoping.

### Your identity on them

The layout is kameKi's; the identity is yours. Without configuration the
reports carry no logo, no firm name and a neutral palette.

```bash
export KAMEKI_BRANDING=~/branding.json
```

```json
{
  "firm": "Acme Security",
  "contact_email": "reports@acme.example",
  "logo": "acme-logo.png",
  "brand_dark": "#101820",
  "brand_accent": "#0066CC"
}
```

`logo` may be relative, and then resolves against the directory holding the
branding file rather than the working directory, which during a run is
wherever `--out` pointed. Keeping the file and the mark in one directory means
the pair survives a clone to any path, and no absolute path out of one
machine's home directory ends up in a file you may share. An absolute path and
a leading `~` both still work.

A ready-made set ships under `branding/`, so a fresh clone can produce branded
files without assembling one:

```bash
./kameki.sh external --branding branding/ejabi/branding.json ...
```

Nothing in `branding/` is a default: a clone that passes no branding file
still emits no firm name, no address and no mark. The identity in
`branding/ejabi` is Ejabi's — copy the directory, replace the mark and the
address, and point `--branding` at your own.

The cover is light, so a mark with pale lettering needs a dark version. If the
file named by `logo` is not there, the build says so and the cover carries no
mark; it does not fail.

Text is set in Selawik, Microsoft's metric-compatible substitute for Segoe UI,
under the SIL Open Font License, which permits embedding. The workbook asks
for Segoe UI by name instead, because a spreadsheet resolves fonts when it
opens and gets the real one.

### What happens to the evidence

Once the four files exist, `kameki-raw-<date>/` and `kameki-<date>.md` are
**removed**. `KEEP_EVIDENCE=1` retains them.

Know what that costs before relying on the default. Every finding in those
four files names the evidence file behind it, and once the directory is gone
those citations no longer resolve. PCI DSS expects scan records to be
retained, and an assessor asking to see the raw output cannot be answered
from a deliverable alone. If the engagement is going anywhere near an audit,
set `KEEP_EVIDENCE=1`.

The removal happens only when the deliverables that replace the evidence were
actually produced. A failed build leaves everything in place.

### Requirements

`reportlab`, `openpyxl` and `Pillow`, which `kameki.sh install` provides.
Pillow is not optional despite only being used for the logo: reportlab hands
it any PNG with an alpha channel. Without them the scan is unaffected and the
four files are skipped with a note saying how to enable them. `kameki.sh
doctor` reports the state of all of it.

---

## Output

```
kameki-<date>.md         the report
kameki-raw-<date>/       evidence
├── cve-all.txt          every unique CVE, all sources
├── cve-kev.txt          CVEs on the CISA actively exploited list
├── risk-scores.txt      per host risk score
├── attack-paths.txt     correlated attack paths
├── auth-ok.txt          hosts where credentials worked
├── auth-fail.txt        hosts with no authenticated assessment
├── credentialed-coverage-gap.txt
│                        each unreachable host and the status code that
│                        explains it, for the coverage a QSA expects to see
│                        documented rather than omitted
├── no-response.txt      targets that never responded
├── mods-state.txt       per exploit module: assessed, or why it was not
├── nse-degraded.txt     hosts re-scanned with a narrower script set after
│                        nmap crashed, so they carry less coverage
├── eol-os.txt           <ip>TAB<evidence>, from nmap's committed answer or a
│                        95%+ top guess, never the tail of a guess list
├── windows-cves.csv     WES-NG findings per host
├── sysinfo/             raw systeminfo per host
├── nse/                 nmap NSE output per host
├── mods/                exploit module output
├── ad/                  Active Directory findings
├── linux/               Linux inventory per host
├── tls/                 TLS assessment per endpoint
├── nuclei.json          web findings
├── services.xml         full nmap XML
└── ports/map.txt        open ports per host
```

The report opens with the two axes that determine whether anything below it
is trustworthy, then attack paths, actively exploited CVEs, and the highest
risk hosts. Coverage gaps are a section of their own, not a footnote.

---

## Limitations

Stated plainly, because a scanner that oversells itself is the problem this
tool exists to detect.

**WES-NG produces false positives.** It infers missing patches from the
installed hotfix list and does not fully model cumulative update
supersedence. Fully patched Server 2022 hosts can be reported as vulnerable.
Validate every finding against the host's build and UBR before it reaches a
client report. The report carries this warning inline.

**This is not a certified compliance deliverable.** Commercial scanners
carry auditor recognition, certified compliance policies, and a support
contract. Those are institutional properties, not technical ones, and no
script provides them. If a regulated assessment is the end product, that is
a decision for whoever owns the engagement, not for the tool.

**WES-NG needs remote command execution.** It parses the output of
`systeminfo` collected over SMB. Where EDR blocks that, the MSRC comparison
still runs — it needs only a registry read — so patch level is assessed
either way, and the report says which method produced each finding.

**Per-product depth is narrower than a commercial feed.** KameKi assesses
operating system patch level authoritatively and service exposure by
version. It does not carry per-product detection for thousands of individual
enterprise applications, and does not claim to.

**Some checks are loud.** Remote command execution, exploit modules and
Kerberoasting will light up any competent SOC. Confirm they are in scope and
that the blue team has been notified.

---

## Authorized testing only

This tool authenticates to hosts, executes remote commands, requests
Kerberos service tickets, and probes for exploitable conditions. Run it only
against systems you own or have explicit written authorization to test.

Scope every engagement in writing before you start. Tell the client's
security team the dates. Run `cleanup` before you leave.

---

## Time limits

Every external call is bounded, because each one has hung a live engagement at
least once:

| variable | default | bounds |
|---|---|---|
| `NXC_CAP` | 15m | each NetExec call |
| `TLS_CAP` | 10m | each TLS endpoint |
| `WEB_CAP` | 30m | the whole nuclei run |
| `SNMP_CAP` | 10m | the onesixtyone sweep |
| `HOST_TIMEOUT` | profile | each nmap host |

`testssl.sh --sneaky` had no bound at all, and on a filtered network a TLS
handshake hangs rather than being refused — one endpoint held a worker for
eight hours with nothing on screen. Anything cut short by a cap is **recorded
and reported as unassessed**, never counted as an endpoint with no issues.

## When a tool fails

A tool that crashed is not a finding of absence. nmap segfaulted on all 39
hosts of one estate and the stage printed `NSE vulnerable states 0  service
CVEs 0`, which the report rendered as *"No NSE script reported a vulnerable
state"* — a scanner failure presented as a clean result, and the stage was
still marked done so a resume would keep it.

Now: exit status is checked per host, failures are counted and printed, the
stage is not marked done if it produced nothing, and the report says
**"Not assessed"** with the remedy instead of "nothing found". The script
that caused those segfaults — `vulners`, which calls out to its API for every
service — has since been removed outright, along with `vulscan`; see below.

A host counts as scanned only if nmap wrote its own `# Nmap done` footer.
`-oN` opens the output file *before* scanning, so a segfault leaves a file
behind that is not a scan — counting files instead of completions let 39
crashed hosts report as \`hosts with output 39 of 39\` with no warning at all.
If a stale `.done-nse` marker from a failed run causes `RESUME=1` to skip the
stage over unusable output, the run says so and prints the command to clear it.

**Service-version CVE mapping is gone.** `vulners` and `vulscan` both match
NVD records against a banner version string, which is the same inference, and
the same false-positive profile, as the commercial scanners this tool exists
to check. Neither was load-bearing: Windows patch level comes from the MSRC
build comparison. Against that, `vulners` segfaulted nmap on all 39 hosts of
one estate, and across every kameKi run whose evidence survives
`cve-service.txt` was **empty** — the mechanism produced no finding at all.
It and the crash-and-retry machinery built around it have been deleted.

`cve-service.txt` still exists and is still filled, by collecting the CVE ids
that ordinary NSE scripts name in their own output. Those come with a script's
own evidence rather than from a version guess.

**`searchsploit` is gone** for the same reason: it matches exploit titles
against banner strings, `exploitdb` is a large apt package that a filtering
mirror would not serve on a live engagement, and no finding in either recent
report rested on it.

**`nuclei` and WES-NG are no longer required.** A missing nuclei means the web
assessment did not run, which is reported as a coverage gap rather than as an
absence of web findings. A missing WES-NG means Windows patch level rests on
the MSRC comparison alone, which is the authoritative source anyway. Neither
aborts the run — exiting over a missing second opinion is how a usable
assessment gets refused.

---

## Windows patch level

Two methods run, and they are reported separately because their error profiles
are opposite.

**MSRC build comparison** is the authoritative one. Microsoft publishes, per
CVE, the exact OS build that fixes it. Windows 10, 11 and Server 2016 and later
ship cumulative updates, so a later cumulative contains every earlier one —
which makes one comparison the entire supersedence check:

```
installed revision  <  the revision Microsoft says fixes this CVE
```

No version ranges, no CPE matching, no inference. If the host is at or above
the fixed build it is not affected, and the method cannot say otherwise. The
host's build, revision and installation type are read from one registry key
over SMB; nothing is copied to the target and no agent is installed.

The data is one JSON document per month from `api.msrc.microsoft.com`, roughly
20 MB, over plain HTTPS with no authentication. `kameki.sh update` fetches the
last six months (`MSRC_MONTHS`) and compiles them into a ~3 MB table. That is
the point of it: the Greenbone feed is several GB over rsync/873, which a
filtering client network kills — and its Windows content is a year stale
regardless. The newest Windows cumulative-update check in the Greenbone
community feed is dated 2025-10-15, and Server 2022 has two checks in total.

What it deliberately will not do:

- It will not assess a build it has no Microsoft data for. Windows 8.1 and
  Server 2012 R2 report 6.x builds and were never serviced by cumulative
  updates, so they are reported as not assessed, with the reason.
- It will not key on the base build alone. Build 26100 is shared by Windows 11
  24H2 and Server 2025, and in September 2026 they required revision 9445 and
  33438. Taking the higher one would report every 24H2 host as missing a patch
  that does not exist for it. Client and server are separate lines, decided by
  the host's own `InstallationType`.
- It will not present a count as complete when it cannot be. A host below the
  oldest month held is missing earlier updates too, so its CVE count is
  reported as a floor.
- It will not guess at a host it could not read. That is a coverage gap and is
  listed as one, with the transport that was tried.

**WES-NG** runs alongside it, mapping the hotfix list from `systeminfo` against
the MSRC bulletin feed. It reaches past the OS — Office, .NET — but its own
documentation is explicit: *"the data provided by Microsoft's MSRC feed is
frequently incomplete and false positives are reported by wes.py"*. Its output
is labelled as inference, to be confirmed, rather than presented beside
authoritative findings as though equivalent.

Every report carries a **data provenance** table: per source, the URL, the
document version and release date, when it was fetched, its size and its
SHA-256. PCI DSS v4.0.1 requirement 11.3.1 requires the scan tool be *"kept up
to date with the latest vulnerability information"* and testing procedure
11.3.1.c has the assessor examine that it is. A feed that failed to sync does
not satisfy that clause, and neither does a carried-in bundle of unknown age,
so the evidence is printed rather than asserted.

---

## Tests

```bash
./tests/run-all.sh
```

Ten suites, no root and no network. Each one slices the real functions out of
`kameki.sh` with `sed` and drives them against stubs, so what is tested is
what ships rather than a copy that drifts.

| Suite | Covers |
|---|---|
| `tests/nse-failure.sh` | that a crashed scan is reported as a coverage gap, never as zero findings: nmap segfaulting on every host, crashing only with the service-CVE script, and exiting 0 while writing nothing |
| `tests/msrc.py` | the Windows patch engine, against the real shapes from Microsoft's own 2026-Jul..Oct documents: the 26100 client/server collision, chronological month ordering, the empty current month, floor counts, and what it refuses to assess |
| `tests/win-facts.sh` | the registry read, against a stubbed NetExec: hexadecimal `REG_DWORD` revisions, the transport ladder when EDR blocks command execution, and a partial read that must be refused rather than completed with a placeholder |
| `tests/protocol-targets.sh` | per-protocol target lists and the Stage 4 wall-clock cap |
| `tests/bundle-archive.sh` | that the offline bundle opens with tools every box already has, and still accepts the older zstd bundles |
| `tests/nxc-state.sh` | that a NetExec output file is classified before it is counted: a crash, a placeholder, a connection banner and real module output are five different states, not one number |
| `tests/counting-honesty.sh` | each number this tool previously got wrong, with the old behaviour asserted alongside the new: LDAP signing read from a banner, an invalid module counted as a finding, exploit modules called clear without running, end-of-life taken from a guess tail, a `[+]` taken for a logon, and risk scored on an unanchored IP |
| `tests/deliverables.sh` | that no client data ships in the generator, that identity is configuration rather than source, that the credential redaction cannot be skipped, and that the evidence is removed only once the files that replace it exist |
| `tests/package-manager.sh` | that the installer selects apt, dnf, yum, zypper, pacman or apk, names each distribution's own packages, and makes no direct apt-get call outside the Debian bundle path |

Each suite was checked by reintroducing the bug it exists to catch and
confirming it fails. A test that cannot fail is not a test.

---

## Requirements

Linux. Developed on Ubuntu and Debian; `install` also drives dnf, yum,
zypper, pacman and apk, and says which it picked. A host with none of those
is told what to install by hand rather than failing partway through.

Core: `nmap`, `nxc` (NetExec), `python3`, `jq`, `awk`.

Optional, each reported as a coverage gap when absent rather than aborting
the run: `nuclei` (web applications), `wes` (WES-NG, a second opinion on
Windows patch level), `testssl.sh` (TLS depth, nmap's ssl scripts are the
fallback), `onesixtyone` (SNMP community strings), `curl`.

`kameki_msrc.py` from this repository has to sit beside `kameki.sh`. It is
stdlib-only — no third-party library, which is the point: on a client box
behind a filtering proxy, `pip install` is exactly what does not work.

No server, no daemon, no database, no feed sync.

`./kameki.sh install` handles all of it.

---

## License

MIT

## Author

[CyberKareem](https://cyberkareem.com)
