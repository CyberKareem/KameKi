"""Detector id -> knowledge-base id mapping, plus fallback content for the
few detector classes no knowledge-base fragment covers."""

NUCLEI_MAP = {
    'CVE-2023-48795': 'nuclei-cve-2023-48795-openssh-terrapin',
    'CVE-2025-14847': 'nuclei-cve-2025-14847-mongodb-mongobleed',
    # Only the /certsrv/ match routes here. The same template also fires on
    # CRL and OCSP paths, which are published over HTTP by design; the kb
    # entry's detection_logic records that distinction.
    'ldap-anonymous-login-detect': 'nuclei-ldap-anonymous-bind',
    'exposed-pki-cert': 'nuclei-exposed-pki-web-enrollment',
    'exposed-zookeeper': 'nuclei-exposed-zookeeper-unauthenticated-access',
    'ftp-anonymous-login': 'nuclei-ftp-anonymous-login',
    'smb-signing': 'nuclei-smb-signing-not-required',
    'smtp-user-enum': 'nuclei-smtp-user-enumeration',
    'snmpv1-community-detect-string': 'nuclei-snmpv1-public-community-string',
}

# The knowledge base records that auth-status.txt is authoritative for SMB
# signing, so the overlapping nuclei template is not reported a second time.
SUPPRESS_NUCLEI = {'smb-signing'}

ALIASES = {
    # SMB / Windows configuration
    'smb-signing-not-required': 'smb-message-signing-not-required',
    'smbv1-enabled': 'smbv1-nt-lm-012-dialect-enabled',
    'smb-null-session': 'smb-null-session-permitted',
    'smb-share-readable': 'smb-share-readable-by-standard-domain-account',
    'smb-share-writable': 'smb-share-writable-by-standard-domain-account',

    # Policy and identity
    'ad-reversible-password-storage': 'ad-password-store-cleartext-enabled',
    'ad-minimum-password-age-none': 'ad-minimum-password-age-zero',
    'ad-short-minimum-password-length': 'ad-minimum-password-length-below-cis',
    'excessive-local-administrators':
        'member-server-excessive-local-administrators',
    'domain-credential-local-admin':
        'low-privilege-domain-account-local-admin-access',

    # Coverage
    'auth-failed-no-patch-data': 'credentialed-smb-authentication-failed',
    'target-no-response': 'supplied-target-no-response-unassessed',
    'no-windows-patch-level-data':
        'windows-patch-level-enumeration-unavailable',
    'version-inference-limitation': 'cve-attribution-by-version-inference',
    'scope-unauthenticated': 'the second scope-authenticated-scan-not-achieved',
    'web-cve-list-not-populated': 'web-application-cve-list-not-populated',
    'retest-depth-gap': 'retest-service-enumeration-not-achieved',
    'nxc-module-coerce_plus': 'nxc-module-coerce_plus',
    'nxc-module-ms17-010': 'nxc-module-ms17-010',
    'nxc-module-zerologon': 'nxc-module-zerologon',
    'nxc-module-printnightmare': 'nxc-module-printnightmare',
    'nxc-module-smbghost': 'nxc-module-smbghost',
    'nxc-module-nopac': 'nxc-module-nopac',
    'nxc-module-petitpotam': 'nxc-module-petitpotam',
    'nxc-module-webdav': 'nxc-module-webdav',
    'nxc-module-spooler': 'nxc-module-spooler',
    'nxc-module-no-verdict': 'nxc-module-no-verdict',
    'service-enumeration-not-achieved': 'service-enumeration-not-achieved',
    'mssql-transport-encryption-not-required': 'mssql-transport-encryption-not-required',
    'ad-machine-account-quota': 'ad-machine-account-quota',
    'ad-password-not-required': 'ad-password-not-required',
    'ldap-channel-binding-unavailable': 'ldap-channel-binding-unavailable',
    'adcs-present-not-assessed': 'adcs-present-not-assessed',
    'ad-check-not-executed': 'ad-check-not-executed',

    # Informational overlays
    'service-detection': 'kameki-service-detection',
    'smb-cifs-detection': 'kameki-smb-cifs-server-detection',
    'msrpc-enumeration': 'kameki-dcerpc-msrpc-enumeration',
    'rdp-detection': 'kameki-microsoft-rdp-detection',
    'winrm-detection': 'kameki-winrm-detection',
    'ssh-detection': 'kameki-ssh-server-type-and-version',
    'web-server-detection': 'kameki-web-server-detection',
    'smb-authorisation-check': 'kameki-smb-login-successful',
    'smb-authorisation-check-failed': 'kameki-smb-login-failed',

    # Service exposure (filled by the cleartext-legacy fragment where present)
    'cleartext-telnet': 'telnet-cleartext-login',
    'cleartext-ftp': 'ftp-cleartext-login',
    'cleartext-rservices': 'berkeley-rlogin-rsh-enabled',
    'legacy-simple-tcp-services': 'legacy-simple-tcp-services',
    'rdp-exposed': 'kameki-microsoft-rdp-detection',
    'vnc-exposed': 'vnc-unencrypted-remote-control',
    'snmp-exposed': 'snmp-tcp-port-exposed',
    'rpcbind-exposed': 'rpcbind-portmapper-exposed',
    'datastore-exposed': 'kameki-mssql-listener-detection',
}

RB = ('Authenticated SMB check using the domain credentials supplied for the '
      'assessment.')
RA = ('Remote active check (protocol negotiation or unauthenticated request) '
      'where the response is evaluated directly.')
RP = ('Remote probe that does some analysis but which is not always fully '
      'reliable.')

FALLBACKS = {
    'directory-coverage-incomplete': {
        'id': 'directory-coverage-incomplete',
        'name': 'Supplied Credentials Do Not Cover Every Directory in Scope',
        'category': 'coverage', 'severity': 'LOW',
        'cvss_v2_score': 0.0, 'cvss_v3_score': 0.0,
        'cvss_v2_vector': '', 'cvss_v3_vector': '', 'cwe': '',
        'summary':
            'The hosts in this scope authenticate against more than one '
            'directory, and the assessment was supplied with an account in '
            'only some of them. Hosts belonging to an uncovered directory '
            'could not be assessed with credentials no matter how they are '
            'configured.',
        'impact':
            'The credentialed portion of the assessment does not represent '
            'the whole scope. Local configuration, patch state, privileged '
            'group membership and share exposure on the uncovered hosts are '
            'unknown, and any statement about the security posture of those '
            'systems rests on unauthenticated network checks alone. Repeated '
            'failed logons against an uncovered directory also risk locking '
            'the assessment account.',
        'solution':
            'Obtain an assessment account in each directory that owns '
            'in-scope hosts, or split the engagement so each directory is '
            'scanned with its own credential set. Re-run the credentialed '
            'stage against the previously uncovered hosts before treating '
            'these results as a complete picture of the estate.',
        'solution_type': 'Mitigation',
        'affected': 'Assessment coverage, not a specific product.',
        'detection_reliability': RB,
        'insight':
            'This is an assessment-coverage finding, not an exploitable '
            'weakness, so it carries no CVSS score and is banded Low for '
            'consistency with the scoring model. Its importance is not '
            'reflected by that band: an uncovered directory means an entire '
            'trust boundary went unexamined, and it is reported separately in '
            'the coverage section of the Executive and Summary reports for '
            'that reason.',
        'references': [
            'https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory',
        ],
    },
    'ad-weak-lockout-threshold': {
        'id': 'ad-weak-lockout-threshold',
        'name': 'Account Lockout Threshold Absent or Permissive',
        'category': 'configuration', 'severity': 'MEDIUM',
        'cvss_v2_score': 5.0, 'cvss_v3_score': 5.3,
        'cvss_v2_vector': 'AV:N/AC:L/Au:N/C:P/I:N/A:N',
        'cvss_v3_vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
        'cwe': 'CWE-307',
        'summary':
            'The domain password policy read from this host either does not '
            'set an account lockout threshold or sets it high enough that an '
            'attacker can attempt a large number of passwords per account '
            'before any account is locked.',
        'impact':
            'Password guessing and password spraying against domain accounts '
            'can continue for far longer before the directory intervenes, '
            'which materially raises the chance that a weak password is found.',
        'solution':
            'Set an account lockout threshold in line with the organisation '
            'password standard, together with a lockout duration and an '
            'observation window, and monitor lockout events centrally.',
        'solution_type': 'Mitigation',
        'affected': 'Microsoft Active Directory domain password policy.',
        'detection_reliability': RB,
        'insight':
            'A lockout threshold trades availability against brute-force '
            'resistance. Where lockout is deliberately disabled to avoid '
            'denial of service, compensating detection of repeated failed '
            'logons should be in place instead.',
        'references': [
            'https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/account-lockout-threshold',
        ],
    },
}


for _tid, _kbid in NUCLEI_MAP.items():
    ALIASES[f'nuclei:{_tid}'] = _kbid
