#!/usr/bin/env python3
"""T-102 — generate artifact_analysis templates from a capability catalog.

Each row in CATALOG becomes one JSON template file in
stages/artifact_analysis/templates/. The template loader picks it up
automatically; T-101's available-scanners endpoint lists every
generated template as a toggleable capability in the UI.

Run:
    python3 scripts/generate_binary_templates.py          # write all
    python3 scripts/generate_binary_templates.py --dry    # preview only

Add a new capability: append a row to CATALOG and re-run. Hand-written
templates (zword-*.json) are not touched.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_DIR = REPO_ROOT / "stages" / "artifact_analysis" / "templates"

# Default kinds every library-adjacent template supports.
_ELF_PE_MACHO = ["elf", "pe", "macho", "macho_universal"]
_WITH_APK = _ELF_PE_MACHO + ["apk", "jar"]


@dataclass(frozen=True)
class SymbolCap:
    """A capability expressed as 'import names → emit one finding each'."""

    slug: str
    name: str
    severity_ceiling: str
    evidence_grade: str
    description: str
    bin_family: str
    chainmap_family: str
    cwe_ids: list[str]
    symbols: list[str]
    reason: str
    submission_sentence_template: str
    supports_kinds: list[str] = field(default_factory=lambda: list(_ELF_PE_MACHO))
    chain_ids: list[str] = field(default_factory=list)
    positive_control: str = ""
    negative_control: str = ""


@dataclass(frozen=True)
class StringCap:
    """A capability expressed as 'match strings against a regex'."""

    slug: str
    name: str
    severity_ceiling: str
    evidence_grade: str
    description: str
    bin_family: str
    chainmap_family: str
    cwe_ids: list[str]
    regex: str
    reason: str
    submission_sentence_template: str
    ignore_case: bool = False
    supports_kinds: list[str] = field(default_factory=lambda: list(_WITH_APK))
    chain_ids: list[str] = field(default_factory=list)
    positive_control: str = ""
    negative_control: str = ""


# ---- Capability catalog ----
# Every entry is a real detection pattern mapped to CWE + bin_family.
# Add new rows here; re-run the script to materialize JSON.

SYMBOL_CAPS: list[SymbolCap] = [
    SymbolCap(
        slug="dangerous_c_runtime",
        name="Unsafe C runtime import (strcpy / sprintf / gets family)",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "Binary imports a C runtime function with no bounds checking "
            "(strcpy/strcat/sprintf/gets/vsprintf). Presence alone is not "
            "a vulnerability — operator must demonstrate attacker-controlled "
            "input reaching the sink (E2 → E3)."
        ),
        bin_family="BIN-MEM-001",
        chainmap_family="BINARY.MEMORY_UNSAFE_LIBC",
        cwe_ids=["CWE-120", "CWE-676"],
        symbols=[
            "strcpy", "strcat", "sprintf", "vsprintf", "gets",
            "scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf",
            "strncpy",
        ],
        reason="Unsafe libc function imported — classic buffer overflow surface",
        submission_sentence_template=(
            "As an attacker I could {attack_outcome} against {target_binary} "
            "by sending {payload_shape} that reaches `{symbol}` at "
            "{call_site_address}, demonstrated by [PoC crash / arbitrary "
            "write / overflow of {buffer} by {overflow_bytes} bytes]."
        ),
        positive_control="In an owned build, send a controlled oversize input and confirm a crash at the call site.",
        negative_control="If the sink always receives a length-bounded argument, finding stays at E2.",
    ),
    SymbolCap(
        slug="format_string_sinks",
        name="Format-string sink imported (printf family without format)",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "Binary imports printf/fprintf/syslog/snprintf. If the attacker "
            "controls the first arg (format string), %n writes attacker-chosen "
            "bytes at attacker-chosen addresses. Confirm format string is not "
            "a literal."
        ),
        bin_family="BIN-MEM-003",
        chainmap_family="BINARY.FORMAT_STRING",
        cwe_ids=["CWE-134"],
        symbols=["printf", "fprintf", "sprintf", "snprintf", "syslog",
                 "err", "errx", "warn", "warnx", "vprintf", "vfprintf"],
        reason="printf-family import — format-string sink if format arg attacker-controlled",
        submission_sentence_template=(
            "As an attacker I could achieve arbitrary read/write in "
            "{target_binary} by controlling the format argument of "
            "`{symbol}` at {call_site_address}, demonstrated by "
            "[%n write / %s read of secret / stack leak]."
        ),
    ),
    SymbolCap(
        slug="command_exec_imports",
        name="Command-execution sink imported",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "Binary imports system/popen/execve/ShellExecute. These are "
            "command-injection sinks if attacker input reaches the argv or "
            "command string."
        ),
        bin_family="BIN-EXEC-001",
        chainmap_family="BINARY.COMMAND_EXEC",
        cwe_ids=["CWE-78"],
        symbols=[
            "system", "popen", "execve", "execv", "execvp", "execvpe",
            "execl", "execle", "execlp", "ShellExecuteA", "ShellExecuteW",
            "CreateProcessA", "CreateProcessW", "WinExec",
        ],
        reason="OS command-execution import — RCE sink if attacker reaches it",
        submission_sentence_template=(
            "As an attacker I could execute arbitrary OS commands as "
            "{process_user} on {target_host} by sending {payload} to "
            "{entry_point} which reaches `{symbol}` at {call_site_address}, "
            "demonstrated by [OOB callback / written marker file]."
        ),
    ),
    SymbolCap(
        slug="weak_hash_imports",
        name="Weak hash function imported (MD4 / MD5 / SHA1)",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "Binary imports MD4/MD5/SHA1 primitives. Broken for cryptographic "
            "integrity; still fine for non-security hashes (checksums, cache "
            "keys). Operator must show the output feeds a security-sensitive "
            "sink (password hash, signature, HMAC key)."
        ),
        bin_family="BIN-CRYPTO-004",
        chainmap_family="BINARY.CRYPTO_WEAK_HASH",
        cwe_ids=["CWE-328", "CWE-327"],
        symbols=[
            "MD4_Init", "MD4_Update", "MD4_Final", "MD4",
            "MD5_Init", "MD5_Update", "MD5_Final", "MD5",
            "SHA1_Init", "SHA1_Update", "SHA1_Final", "SHA1",
            "EVP_md4", "EVP_md5", "EVP_sha1",
            "CC_MD4_Init", "CC_MD5_Init", "CC_SHA1_Init",
        ],
        reason="Collision-broken hash import — unsafe for signatures / password derivation",
        submission_sentence_template=(
            "As an attacker I could {attack_outcome} against {target_binary} "
            "by exploiting the collision weakness of `{symbol}` used at "
            "{call_site_address}, demonstrated by [collision PoC / forged "
            "signature / preimage attack]."
        ),
    ),
    SymbolCap(
        slug="weak_cipher_imports",
        name="Broken symmetric cipher imported (DES / 3DES / RC4 / Blowfish)",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "Binary imports DES/3DES/RC4/Blowfish/RC2. These ciphers are "
            "broken for confidentiality in 2026+. Demonstrating impact "
            "requires showing the cipher protects attacker-reachable data."
        ),
        bin_family="BIN-CRYPTO-003",
        chainmap_family="BINARY.CRYPTO_WEAK_CIPHER",
        cwe_ids=["CWE-327"],
        symbols=[
            "DES_set_key", "DES_encrypt1", "DES_ecb_encrypt",
            "RC4", "RC4_set_key",
            "BF_set_key", "BF_encrypt",
            "RC2_set_key",
            "EVP_des_ecb", "EVP_des_cbc", "EVP_rc4", "EVP_bf_cbc",
            "CCCrypt",
        ],
        reason="Cryptographically broken cipher imported",
        submission_sentence_template=(
            "As an attacker I could recover plaintext of {secret_data} from "
            "{target_binary} by exploiting the weakness of `{symbol}`, "
            "demonstrated by [known-plaintext / biased-byte recovery]."
        ),
    ),
    SymbolCap(
        slug="deprecated_tls",
        name="Deprecated TLS/SSL version API imported (SSLv2 / SSLv3 / TLSv1.0)",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "Binary imports SSLv2_client_method / SSLv3_method / TLSv1_method. "
            "POODLE (SSLv3) and BEAST (TLSv1.0) attacks apply if the binary "
            "actually negotiates these versions."
        ),
        bin_family="BIN-TLS-001",
        chainmap_family="BINARY.TLS_WEAK_VERSION",
        cwe_ids=["CWE-327", "CWE-326"],
        symbols=[
            "SSLv2_method", "SSLv2_client_method", "SSLv2_server_method",
            "SSLv3_method", "SSLv3_client_method", "SSLv3_server_method",
            "TLSv1_method", "TLSv1_client_method", "TLSv1_server_method",
            "TLSv1_1_method", "TLSv1_1_client_method",
        ],
        reason="Deprecated TLS/SSL version API imported — POODLE/BEAST exposure",
        submission_sentence_template=(
            "As an attacker on-path to {target_binary}'s TLS handshake I "
            "could downgrade to {weak_version} via `{symbol}` and decrypt "
            "{sensitive_data}, demonstrated by [handshake log + decrypted "
            "payload]."
        ),
    ),
    SymbolCap(
        slug="unsafe_tempfile",
        name="Race-prone tempfile function imported",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "Binary imports tmpnam/tempnam/mktemp/mkstemps-with-suffix. Racy "
            "between name generation and open — classic TOCTOU for local "
            "privilege escalation on multi-user systems."
        ),
        bin_family="BIN-FS-002",
        chainmap_family="BINARY.TEMPFILE_TOCTOU",
        cwe_ids=["CWE-377", "CWE-367"],
        symbols=["tmpnam", "tempnam", "mktemp", "tmpnam_r"],
        reason="TOCTOU-prone tempfile import",
        submission_sentence_template=(
            "As an unprivileged local attacker on {target_host} I could "
            "{attack_outcome} by winning the TOCTOU race between `{symbol}` "
            "and the subsequent open in {target_binary}, demonstrated by "
            "[symlink race PoC]."
        ),
    ),
    SymbolCap(
        slug="anti_debug_imports",
        name="Anti-debug / anti-analysis API imported",
        severity_ceiling="INFO",
        evidence_grade="E1",
        description=(
            "Binary imports IsDebuggerPresent / CheckRemoteDebuggerPresent / "
            "ptrace(PTRACE_TRACEME) / sysctl. Not a vulnerability by itself "
            "— informational classifier for operator triage (RE evasion / "
            "malware-adjacent)."
        ),
        bin_family="BIN-RE-001",
        chainmap_family="BINARY.ANTI_ANALYSIS",
        cwe_ids=[],
        symbols=[
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess", "OutputDebugStringA",
            "ptrace",
        ],
        reason="Anti-debug import — informational",
        submission_sentence_template="",
    ),
    SymbolCap(
        slug="process_injection_imports",
        name="Windows process-injection primitives imported",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "Binary imports CreateRemoteThread / WriteProcessMemory / "
            "VirtualAllocEx / NtMapViewOfSection. Hallmark of DLL injection / "
            "process hollowing — operator triage for malware-adjacent or "
            "trusted-process abuse."
        ),
        bin_family="BIN-RE-002",
        chainmap_family="BINARY.PROC_INJECTION",
        cwe_ids=["CWE-427"],
        symbols=[
            "CreateRemoteThread", "CreateRemoteThreadEx",
            "WriteProcessMemory", "ReadProcessMemory",
            "VirtualAllocEx", "VirtualProtectEx",
            "NtMapViewOfSection", "NtUnmapViewOfSection",
            "QueueUserAPC", "SetWindowsHookExA", "SetWindowsHookExW",
        ],
        reason="Process-injection primitive import",
        submission_sentence_template="",
    ),
    SymbolCap(
        slug="signal_handler_unsafe",
        name="Non-async-signal-safe function imported alongside signal()",
        severity_ceiling="MEDIUM",
        evidence_grade="E1",
        description=(
            "Binary imports signal/sigaction plus malloc/printf-family. These "
            "are not async-signal-safe (POSIX.1-2017 §2.4). A signal fired "
            "mid-free can corrupt heap state."
        ),
        bin_family="BIN-CONC-001",
        chainmap_family="BINARY.SIGNAL_UNSAFE",
        cwe_ids=["CWE-364"],
        symbols=["signal", "sigaction", "sigsetjmp", "siglongjmp"],
        reason="Signal handler primitive imported — audit for async-signal-unsafe use",
        submission_sentence_template="",
    ),
    SymbolCap(
        slug="setuid_management",
        name="setuid/setgid management imported (privilege-sensitive)",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "Binary imports setuid/setgid/seteuid/setegid. A privilege-dropping "
            "mistake here (checking only one of ruid/euid/suid) is a classic "
            "LPE primitive."
        ),
        bin_family="BIN-PRIV-001",
        chainmap_family="BINARY.PRIV_DROP",
        cwe_ids=["CWE-271", "CWE-273"],
        symbols=[
            "setuid", "setgid", "seteuid", "setegid",
            "setreuid", "setregid", "setresuid", "setresgid",
            "initgroups", "setgroups",
        ],
        reason="Privilege-management import — audit for incomplete drop",
        submission_sentence_template=(
            "As a local attacker on {target_host} I could retain elevated "
            "privilege in {target_binary} by exploiting the incomplete "
            "privilege-drop at `{symbol}` {call_site_address}, demonstrated "
            "by [geteuid after drop == 0 or target uid]."
        ),
    ),
    SymbolCap(
        slug="jni_native_bindings",
        name="JNI native-binding registration imported (Android surface)",
        severity_ceiling="MEDIUM",
        evidence_grade="E1",
        description=(
            "APK/JAR native library imports JNI registration APIs. Attack "
            "surface for memory-unsafe interop — any native function "
            "reachable from Java code via @SuppressWarnings-style unchecked "
            "casts is a potential RCE path."
        ),
        bin_family="BIN-MOBILE-001",
        chainmap_family="BINARY.JNI_SURFACE",
        cwe_ids=[],
        symbols=[
            "RegisterNatives", "GetStringUTFChars", "GetByteArrayElements",
            "NewByteArray", "GetDirectBufferAddress",
            "JNI_OnLoad",
        ],
        reason="JNI registration import — native surface for Android RCE triage",
        submission_sentence_template="",
        supports_kinds=_WITH_APK,
    ),
]

STRING_CAPS: list[StringCap] = [
    StringCap(
        slug="rsa_private_key",
        name="RSA / EC / OpenSSH private-key material in strings",
        severity_ceiling="CRITICAL",
        evidence_grade="E4",
        description=(
            "Binary strings contain a PEM-encoded private key header. Keys "
            "shipped inside a binary are retrievable by any user that can "
            "download the binary. Operator must verify the key is active "
            "(signs/decrypts real traffic) to reach E5."
        ),
        bin_family="BIN-SECRET-001",
        chainmap_family="BINARY.HARDCODED_PRIVATE_KEY",
        cwe_ids=["CWE-798", "CWE-321"],
        regex=r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-----",
        reason="Hardcoded private-key PEM in binary strings",
        submission_sentence_template=(
            "As an attacker with access to {target_binary} I could "
            "impersonate / decrypt traffic for {service} by extracting the "
            "private key at {string_offset}, demonstrated by [signed "
            "assertion verifiable against {service}'s public key]."
        ),
    ),
    StringCap(
        slug="aws_access_key",
        name="AWS access-key identifier in strings",
        severity_ceiling="CRITICAL",
        evidence_grade="E3",
        description=(
            "String matches AWS AKIA/ASIA/AIDA/AROA prefix shape. If the key "
            "is live (operator confirms with sts:GetCallerIdentity against "
            "an isolated account), it is a credential disclosure."
        ),
        bin_family="BIN-SECRET-003",
        chainmap_family="BINARY.HARDCODED_CLOUD_CRED",
        cwe_ids=["CWE-798"],
        regex=r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|ACCA)[0-9A-Z]{16}\b",
        reason="AWS access key identifier in strings — likely hardcoded credential",
        submission_sentence_template=(
            "As an attacker I could access {aws_account}'s cloud resources "
            "by using the AWS access key leaked at {string_offset} of "
            "{target_binary}, demonstrated by [sts:GetCallerIdentity output]."
        ),
        ignore_case=False,
    ),
    StringCap(
        slug="github_token",
        name="GitHub / GitLab personal access token in strings",
        severity_ceiling="CRITICAL",
        evidence_grade="E3",
        description=(
            "String matches GitHub/GitLab PAT prefix (ghp_, gho_, ghu_, ghs_, "
            "ghr_, glpat-). Live PATs expose private repos, pipelines, and "
            "sometimes org secrets."
        ),
        bin_family="BIN-SECRET-005",
        chainmap_family="BINARY.HARDCODED_VCS_TOKEN",
        cwe_ids=["CWE-798"],
        regex=r"\b(?:gh[oprsu]_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{20,})\b",
        reason="GitHub/GitLab PAT prefix in binary strings",
        submission_sentence_template=(
            "As an attacker I could read private repositories / write to "
            "pipelines in {target_org} by using the PAT leaked at "
            "{string_offset}, demonstrated by [authenticated API response]."
        ),
    ),
    StringCap(
        slug="slack_webhook",
        name="Slack / Discord webhook URL in strings",
        severity_ceiling="MEDIUM",
        evidence_grade="E3",
        description=(
            "Hardcoded Slack / Discord webhook URL. An attacker can spoof "
            "messages into the target channel — social-engineering surface "
            "and abuse vector."
        ),
        bin_family="BIN-SECRET-006",
        chainmap_family="BINARY.HARDCODED_WEBHOOK",
        cwe_ids=["CWE-798"],
        regex=r"https://(?:hooks\.slack\.com/services/|discord(?:app)?\.com/api/webhooks/)[A-Za-z0-9/_-]+",
        reason="Hardcoded chat webhook — message-spoof primitive",
        submission_sentence_template="",
    ),
    StringCap(
        slug="jdbc_connection",
        name="JDBC / database connection string with credentials",
        severity_ceiling="HIGH",
        evidence_grade="E3",
        description=(
            "String contains jdbc://user:password@host or similar. Direct "
            "DB credentials on-wire; operator confirms by connecting from "
            "an isolated host."
        ),
        bin_family="BIN-SECRET-004",
        chainmap_family="BINARY.HARDCODED_DB_CRED",
        cwe_ids=["CWE-798", "CWE-259"],
        regex=r"(?:jdbc:|mongodb(?:\+srv)?://|postgres(?:ql)?://|mysql://|redis://)[^\s'\"]*:[^@\s]+@",
        reason="Database connection URL with embedded credentials",
        submission_sentence_template=(
            "As an attacker with network path to {db_host}, I could "
            "connect to {database} using the credentials leaked at "
            "{string_offset}, demonstrated by [authenticated SELECT output]."
        ),
    ),
    StringCap(
        slug="internal_hostname",
        name="Internal hostname / domain in strings (.local, .internal, .corp)",
        severity_ceiling="INFO",
        evidence_grade="E1",
        description=(
            "String matches an internal-only DNS suffix. Useful for operator "
            "to map internal attack surface during OSINT; not a vulnerability "
            "by itself."
        ),
        bin_family="BIN-INFO-001",
        chainmap_family="BINARY.INTERNAL_HOST_LEAK",
        cwe_ids=["CWE-200"],
        regex=r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:local|internal|corp|lan|home|intranet)\b",
        reason="Internal hostname leaked in binary strings",
        submission_sentence_template="",
        ignore_case=True,
    ),
    StringCap(
        slug="rfc1918_ip",
        name="RFC1918 / link-local IP hardcoded in strings",
        severity_ceiling="INFO",
        evidence_grade="E1",
        description=(
            "Hardcoded internal IP (10.x, 172.16-31.x, 192.168.x, 169.254.x). "
            "Operator triage — can indicate hardcoded C2, lab setup leak, or "
            "broken config pattern."
        ),
        bin_family="BIN-INFO-002",
        chainmap_family="BINARY.INTERNAL_IP_LEAK",
        cwe_ids=["CWE-200"],
        regex=(
            r"\b(?:10(?:\.\d{1,3}){3}|"
            r"172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|"
            r"192\.168(?:\.\d{1,3}){2}|"
            r"169\.254(?:\.\d{1,3}){2})\b"
        ),
        reason="Hardcoded private IP range",
        submission_sentence_template="",
    ),
    StringCap(
        slug="cleartext_protocol",
        name="Cleartext network protocol URL hardcoded",
        severity_ceiling="LOW",
        evidence_grade="E2",
        description=(
            "Hardcoded http://, ftp://, telnet://, or ldap:// URL. If the "
            "URL fetches sensitive data or accepts auth, network attackers "
            "can read / tamper."
        ),
        bin_family="BIN-NET-001",
        chainmap_family="BINARY.CLEARTEXT_PROTOCOL",
        cwe_ids=["CWE-319"],
        regex=r"\b(?:http|ftp|telnet|ldap|gopher)://[A-Za-z0-9.-]+(?::\d+)?/",
        reason="Cleartext protocol URL hardcoded",
        submission_sentence_template="",
    ),
    StringCap(
        slug="firebase_config",
        name="Firebase project config in strings",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "Firebase projectId/apiKey leaked. API key alone is public, but "
            "combined with insecure Firestore / Realtime DB rules, allows "
            "any user to read/write all data."
        ),
        bin_family="BIN-SECRET-007",
        chainmap_family="BINARY.FIREBASE_CONFIG_LEAK",
        cwe_ids=["CWE-200"],
        regex=r"AIza[0-9A-Za-z_-]{35}",
        reason="Firebase / Google API key — audit DB rules before claiming impact",
        submission_sentence_template="",
    ),
    StringCap(
        slug="jwt_signing_secret_hint",
        name="JWT / Bearer token string hardcoded",
        severity_ceiling="HIGH",
        evidence_grade="E3",
        description=(
            "String matches eyJ...eyJ... (unsigned/base64 JWT). If this is "
            "an admin or service-account token and still valid, direct "
            "privilege-grant primitive."
        ),
        bin_family="BIN-SECRET-008",
        chainmap_family="BINARY.HARDCODED_JWT",
        cwe_ids=["CWE-798"],
        regex=r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        reason="JWT token hardcoded in binary",
        submission_sentence_template=(
            "As an attacker I could impersonate {jwt_subject} on {service} "
            "by replaying the JWT leaked at {string_offset}, demonstrated "
            "by [authenticated request + response showing elevated role]."
        ),
    ),
    StringCap(
        slug="generic_password_literal",
        name="password=/token=/secret= literal in strings",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "String matches foo=something — common hardcoded-credential "
            "pattern. High FP rate (also matches URL params / debug strings); "
            "operator must decompile the context to decide."
        ),
        bin_family="BIN-SECRET-009",
        chainmap_family="BINARY.HARDCODED_LITERAL",
        cwe_ids=["CWE-798"],
        regex=r"(?:password|passwd|pwd|token|secret|api[_-]?key|auth[_-]?key)=\s*[A-Za-z0-9+/=_-]{6,}",
        reason="password=/token= literal — potential hardcoded credential",
        submission_sentence_template="",
        ignore_case=True,
    ),
    StringCap(
        slug="s3_bucket_url",
        name="S3 bucket URL in strings",
        severity_ceiling="LOW",
        evidence_grade="E2",
        description=(
            "Hardcoded *.s3.amazonaws.com / *.s3.*.amazonaws.com URL. If the "
            "bucket is public or has misconfigured policy, data disclosure."
        ),
        bin_family="BIN-INFO-003",
        chainmap_family="BINARY.S3_BUCKET_LEAK",
        cwe_ids=["CWE-200"],
        regex=r"\b[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\b",
        reason="S3 bucket hostname in strings — probe for public listing",
        submission_sentence_template="",
    ),
    StringCap(
        slug="stripe_secret",
        name="Stripe secret / live / restricted key in strings",
        severity_ceiling="CRITICAL",
        evidence_grade="E3",
        description=(
            "String matches sk_live_/sk_test_/rk_live_. Live Stripe secret "
            "keys grant full merchant-account access."
        ),
        bin_family="BIN-SECRET-010",
        chainmap_family="BINARY.HARDCODED_STRIPE_KEY",
        cwe_ids=["CWE-798"],
        regex=r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}\b",
        reason="Stripe secret-key prefix in binary strings",
        submission_sentence_template=(
            "As an attacker I could access the Stripe merchant account for "
            "{target_org} using the secret key leaked at {string_offset}, "
            "demonstrated by [authenticated /v1/balance response]."
        ),
    ),
    StringCap(
        slug="sendgrid_key",
        name="SendGrid API key in strings",
        severity_ceiling="HIGH",
        evidence_grade="E3",
        description=(
            "String matches SG.xxx.yyy. Live SendGrid key allows sending "
            "email on behalf of the victim domain."
        ),
        bin_family="BIN-SECRET-011",
        chainmap_family="BINARY.HARDCODED_EMAIL_KEY",
        cwe_ids=["CWE-798"],
        regex=r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
        reason="SendGrid API key prefix — email-send primitive",
        submission_sentence_template="",
    ),
    StringCap(
        slug="twilio_key",
        name="Twilio Account SID / Auth Token in strings",
        severity_ceiling="HIGH",
        evidence_grade="E3",
        description=(
            "String matches ACxxxxxxxx (Twilio Account SID) or "
            "SKxxxxxxxx (API key SID). Live Twilio credentials enable SMS/"
            "voice spoofing from the victim's number."
        ),
        bin_family="BIN-SECRET-012",
        chainmap_family="BINARY.HARDCODED_TWILIO",
        cwe_ids=["CWE-798"],
        regex=r"\b(?:AC|SK)[a-f0-9]{32}\b",
        reason="Twilio AC/SK prefix in binary strings",
        submission_sentence_template="",
    ),
    StringCap(
        slug="debug_build_marker",
        name="Debug build indicator (__FILE__ / assert / PDB path)",
        severity_ceiling="INFO",
        evidence_grade="E1",
        description=(
            "Strings reveal the source file path, assertion text, or Windows "
            "PDB path. Not a vulnerability but useful for attacker recon of "
            "internal filesystem layout + build server identity."
        ),
        bin_family="BIN-INFO-004",
        chainmap_family="BINARY.DEBUG_LEAK",
        cwe_ids=["CWE-209"],
        regex=r"(?:[a-zA-Z]:\\|/)(?:home|Users|build|src|jenkins|runner)[/\\][^\s'\"]+\.(?:c|cc|cpp|cxx|m|mm|rs|go|pdb)\b",
        reason="Source path / PDB path leaked in binary strings",
        submission_sentence_template="",
    ),
    StringCap(
        slug="debug_todo_literal",
        name="TODO / FIXME / XXX / HACK literal visible in strings",
        severity_ceiling="INFO",
        evidence_grade="E1",
        description=(
            "Developer-note strings shipped to prod. Operator triage — "
            "sometimes points at known-weak code paths the author flagged."
        ),
        bin_family="BIN-INFO-005",
        chainmap_family="BINARY.DEBUG_NOTE",
        cwe_ids=["CWE-540"],
        regex=r"\b(?:TODO|FIXME|XXX|HACK|KLUDGE|BUG)[:\s]",
        reason="Developer-note literal leaked",
        submission_sentence_template="",
    ),
    StringCap(
        slug="python_pickle_import",
        name="Python pickle/marshal/shelve import hint",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "Binary strings mention cPickle / pickle.loads / marshal.loads / "
            "shelve. Insecure deserialization sink if network input reaches "
            "the loader."
        ),
        bin_family="BIN-EXEC-002",
        chainmap_family="BINARY.PYTHON_DESERIALIZATION",
        cwe_ids=["CWE-502"],
        regex=r"\b(?:cPickle|pickle\.loads?|marshal\.loads|shelve\.open)\b",
        reason="Python pickle/marshal/shelve reference — deserialization sink",
        submission_sentence_template="",
    ),
    StringCap(
        slug="java_runtime_exec",
        name="Java Runtime.exec / ProcessBuilder in strings",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "APK/JAR strings reference Runtime.exec or ProcessBuilder. OS "
            "command-execution surface — RCE if attacker reaches the argv."
        ),
        bin_family="BIN-EXEC-003",
        chainmap_family="BINARY.JAVA_EXEC",
        cwe_ids=["CWE-78"],
        regex=r"\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|Runtime/exec)\b",
        reason="Java process-exec reference — OS-command sink",
        submission_sentence_template="",
        supports_kinds=_WITH_APK,
    ),
    StringCap(
        slug="objc_webview_js_bridge",
        name="UIWebView / JavaScriptCore bridge symbol references",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "iOS binary references UIWebView (deprecated) / JavaScriptCore "
            "bridge. Deprecated UIWebView allows HTTP loads and XSS-style "
            "attacks against the embedded JS runtime."
        ),
        bin_family="BIN-MOBILE-002",
        chainmap_family="BINARY.IOS_WEBVIEW",
        cwe_ids=["CWE-749"],
        regex=r"\b(?:UIWebView|JSContext|evaluateJavaScript:|loadRequest:)\b",
        reason="UIWebView / JSContext reference — deprecated iOS web surface",
        submission_sentence_template="",
        supports_kinds=["macho", "macho_universal"],
    ),
    StringCap(
        slug="android_webview_js_bridge",
        name="Android WebView addJavascriptInterface reference",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "APK references addJavascriptInterface. If used with an HTTP "
            "URL and attacker-controlled JS, direct RCE on the device via "
            "the exposed Java class."
        ),
        bin_family="BIN-MOBILE-003",
        chainmap_family="BINARY.ANDROID_JSIFACE",
        cwe_ids=["CWE-749"],
        regex=r"\baddJavascriptInterface\b",
        reason="Android addJavascriptInterface reference — JS→Java RCE surface",
        submission_sentence_template=(
            "As an attacker on-path to {target_app}'s WebView, I could "
            "execute arbitrary Java code on the device by injecting JS "
            "that calls the exposed `{js_interface}`, demonstrated by "
            "[captured HTTP response + device log showing method invoked]."
        ),
        supports_kinds=_WITH_APK,
    ),
    StringCap(
        slug="electron_node_integration",
        name="Electron nodeIntegration / contextIsolation hint",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "Electron binary strings mention nodeIntegration / webSecurity "
            "/ contextIsolation. Operator must open resources.asar to verify "
            "whether a BrowserWindow actually enables nodeIntegration."
        ),
        bin_family="BIN-ELECTRON-001",
        chainmap_family="BINARY.ELECTRON_NODE_INTEG",
        cwe_ids=["CWE-749"],
        regex=r"\b(?:nodeIntegration|contextIsolation|webSecurity|allowRunningInsecureContent)\b",
        reason="Electron security-flag reference — unpack ASAR to verify",
        submission_sentence_template="",
    ),
    StringCap(
        slug="cors_wildcard",
        name="Access-Control-Allow-Origin:* in strings",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "Server-binary strings contain a literal CORS wildcard header. "
            "Combined with cookie-based auth or credentialed fetches, cross-"
            "origin data theft."
        ),
        bin_family="BIN-NET-002",
        chainmap_family="BINARY.CORS_WILDCARD",
        cwe_ids=["CWE-942"],
        regex=r"Access-Control-Allow-Origin:\s*\*",
        reason="CORS wildcard hardcoded in response headers",
        submission_sentence_template="",
    ),
    StringCap(
        slug="sql_format_pattern",
        name="SQL statement with format-string placeholder in strings",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "String contains a SQL verb followed by printf-style formatter "
            "(SELECT * FROM users WHERE id = %s). If attacker input reaches "
            "the format, SQL injection."
        ),
        bin_family="BIN-SQL-001",
        chainmap_family="BINARY.SQLI_FORMAT",
        cwe_ids=["CWE-89"],
        regex=r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]{1,200}%(?:s|d|lld|.0s)",
        reason="SQL statement built via format-string — potential SQLi sink",
        submission_sentence_template="",
        ignore_case=True,
    ),
    StringCap(
        slug="xml_entity_resolver",
        name="XML entity/DOCTYPE/External-DTD reference",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "String references ENTITY / DOCTYPE / SYSTEM / resolveEntity. "
            "XXE sink if attacker XML reaches the parser with external "
            "entities enabled."
        ),
        bin_family="BIN-XML-001",
        chainmap_family="BINARY.XXE",
        cwe_ids=["CWE-611"],
        regex=r"<!DOCTYPE|<!ENTITY|SYSTEM\s+[\"']file:|resolveEntity",
        reason="XML DOCTYPE/ENTITY reference — XXE surface",
        submission_sentence_template="",
    ),
    StringCap(
        slug="ldap_filter_build",
        name="LDAP filter-build literal (unescaped user-like substitution)",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "String matches (|(uid=%s)) / (&(cn=%s)) / similar LDAP filter "
            "with format placeholder. LDAP injection if attacker input "
            "lands unescaped."
        ),
        bin_family="BIN-LDAP-001",
        chainmap_family="BINARY.LDAP_INJECTION",
        cwe_ids=["CWE-90"],
        regex=r"\([|&!]?\([a-z]+=%s\)",
        reason="LDAP filter built via %s substitution — injection risk",
        submission_sentence_template="",
    ),
    StringCap(
        slug="http_basic_auth_hardcoded",
        name="HTTP Basic Auth header hardcoded",
        severity_ceiling="HIGH",
        evidence_grade="E3",
        description=(
            "Hardcoded Authorization: Basic + non-trivial base64. Operator "
            "base64-decodes and checks whether it maps to a real credential."
        ),
        bin_family="BIN-SECRET-013",
        chainmap_family="BINARY.HARDCODED_BASIC_AUTH",
        cwe_ids=["CWE-798"],
        regex=r"Authorization:\s*Basic\s+[A-Za-z0-9+/=]{12,}",
        reason="HTTP Basic Auth header hardcoded",
        submission_sentence_template="",
    ),
    StringCap(
        slug="oauth_client_secret",
        name="OAuth client_secret parameter in strings",
        severity_ceiling="HIGH",
        evidence_grade="E2",
        description=(
            "String contains client_secret=XXXX. If this is an installed "
            "app's secret for a confidential-client-flavoured flow, it "
            "undermines the OAuth security model."
        ),
        bin_family="BIN-SECRET-014",
        chainmap_family="BINARY.HARDCODED_OAUTH_SECRET",
        cwe_ids=["CWE-798"],
        regex=r"client_secret[=:][\s\"']*[A-Za-z0-9_-]{16,}",
        reason="OAuth client_secret literal — audit flow / confidentiality assumption",
        submission_sentence_template="",
        ignore_case=True,
    ),
    StringCap(
        slug="azure_storage_key",
        name="Azure Storage account key / SAS token in strings",
        severity_ceiling="CRITICAL",
        evidence_grade="E3",
        description=(
            "String matches AccountKey= or ?sv=...sig= (SAS). Hardcoded "
            "Azure Storage credentials = read/write blob access as the "
            "named account."
        ),
        bin_family="BIN-SECRET-015",
        chainmap_family="BINARY.HARDCODED_AZURE_KEY",
        cwe_ids=["CWE-798"],
        regex=r"AccountKey=[A-Za-z0-9+/=]{40,}|\?sv=\d{4}-\d{2}-\d{2}&[^\s'\"]*sig=",
        reason="Azure Storage account key / SAS token hardcoded",
        submission_sentence_template="",
    ),
    StringCap(
        slug="google_service_account",
        name="Google service-account JSON blob in strings",
        severity_ceiling="CRITICAL",
        evidence_grade="E4",
        description=(
            "String contains a 'type: service_account' JSON blob or "
            "private_key_id/private_key marker pair. Full GCP service-"
            "account credentials embedded in binary."
        ),
        bin_family="BIN-SECRET-016",
        chainmap_family="BINARY.HARDCODED_GCP_SA",
        cwe_ids=["CWE-798"],
        regex=r'"type"\s*:\s*"service_account"|"private_key_id"\s*:\s*"[a-f0-9]{30,}"',
        reason="GCP service-account JSON key hardcoded",
        submission_sentence_template="",
    ),
    StringCap(
        slug="npm_token",
        name="npm access token in strings",
        severity_ceiling="HIGH",
        evidence_grade="E3",
        description=(
            "String matches npm_<40chars>. Live npm tokens allow publishing "
            "/ hijacking scopes the token owner can write to."
        ),
        bin_family="BIN-SECRET-017",
        chainmap_family="BINARY.HARDCODED_NPM_TOKEN",
        cwe_ids=["CWE-798"],
        regex=r"\bnpm_[A-Za-z0-9]{36,}\b",
        reason="npm access token in binary strings",
        submission_sentence_template="",
    ),
    StringCap(
        slug="private_registry_url",
        name="Private package-registry URL in strings",
        severity_ceiling="LOW",
        evidence_grade="E1",
        description=(
            "String references Artifactory / Nexus / GitHub Packages / "
            "private npm registry URL. Operator reconnaissance — can "
            "enumerate internal package namespaces for confusion attacks."
        ),
        bin_family="BIN-SUPPLY-001",
        chainmap_family="BINARY.PRIVATE_REGISTRY_LEAK",
        cwe_ids=["CWE-200"],
        regex=r"\bhttps?://[a-z0-9.-]+/(?:artifactory|nexus|repository|packages)/[a-z0-9.-]+",
        reason="Private package registry URL — dependency-confusion surface",
        submission_sentence_template="",
        ignore_case=True,
    ),
    StringCap(
        slug="firebase_db_url",
        name="Firebase Realtime DB URL in strings",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "Hardcoded firebaseio.com URL. If rules are permissive, "
            "attacker reads/writes DB directly. Operator must test rules."
        ),
        bin_family="BIN-FIREBASE-001",
        chainmap_family="BINARY.FIREBASE_DB_LEAK",
        cwe_ids=["CWE-200"],
        regex=r"\bhttps?://[a-z0-9-]+\.firebaseio\.com",
        reason="Firebase Realtime DB URL hardcoded",
        submission_sentence_template="",
        ignore_case=True,
    ),
    StringCap(
        slug="smb_share",
        name="SMB/UNC share path in strings",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        description=(
            "Hardcoded \\\\host\\share or smb:// path. Potential credential-"
            "harvesting NTLM-relay bait or internal-infrastructure leak."
        ),
        bin_family="BIN-NET-003",
        chainmap_family="BINARY.SMB_PATH_LEAK",
        cwe_ids=["CWE-200"],
        regex=r"\\\\[a-zA-Z0-9.-]+\\[a-zA-Z0-9$_.-]+|smb://[a-zA-Z0-9.-]+/",
        reason="SMB/UNC share path hardcoded",
        submission_sentence_template="",
    ),
]


# ---------- JSON materialization ----------


def _render_symbol(cap: SymbolCap) -> dict:
    template_id = f"fork.generated.{cap.slug}"
    info: dict = {
        "name": cap.name,
        "severity_ceiling": cap.severity_ceiling,
        "evidence_grade": cap.evidence_grade,
        "description": cap.description,
        "bin_family": cap.bin_family,
        "chainmap_family": cap.chainmap_family,
        "cwe_ids": cap.cwe_ids,
        "chain_ids": cap.chain_ids,
    }
    if cap.submission_sentence_template:
        info["submission_sentence_template"] = cap.submission_sentence_template
    if cap.positive_control:
        info["positive_control"] = cap.positive_control
    if cap.negative_control:
        info["negative_control"] = cap.negative_control
    return {
        "id": template_id,
        "info": info,
        "supports_kinds": cap.supports_kinds,
        "pipeline": [
            {"op": "import"},
            {"op": "symbols", "view": "imports", "page_limit": 50},
        ],
        "matchers": [
            {
                "type": "symbol_name_in",
                "names": cap.symbols,
                "emit_per_match": True,
                "reason": cap.reason,
            }
        ],
    }


def _render_string(cap: StringCap) -> dict:
    template_id = f"fork.generated.{cap.slug}"
    info: dict = {
        "name": cap.name,
        "severity_ceiling": cap.severity_ceiling,
        "evidence_grade": cap.evidence_grade,
        "description": cap.description,
        "bin_family": cap.bin_family,
        "chainmap_family": cap.chainmap_family,
        "cwe_ids": cap.cwe_ids,
        "chain_ids": cap.chain_ids,
    }
    if cap.submission_sentence_template:
        info["submission_sentence_template"] = cap.submission_sentence_template
    matcher: dict = {
        "type": "string_regex",
        "regex": cap.regex,
        "reason": cap.reason,
    }
    if cap.ignore_case:
        matcher["ignore_case"] = True
    return {
        "id": template_id,
        "info": info,
        "supports_kinds": cap.supports_kinds,
        "pipeline": [
            {"op": "strings", "min_len": 6, "page_limit": 2000},
        ],
        "matchers": [matcher],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry", action="store_true", help="preview only")
    args = parser.parse_args()

    TEMPLATE_DIR.mkdir(parents=True, exist_ok=True)
    written = 0
    for cap in SYMBOL_CAPS:
        payload = _render_symbol(cap)
        path = TEMPLATE_DIR / f"fork-generated-{cap.slug.replace('_', '-')}.json"
        if args.dry:
            print("DRY", path)
            continue
        path.write_text(json.dumps(payload, indent=2) + "\n")
        written += 1
    for cap in STRING_CAPS:
        payload = _render_string(cap)
        path = TEMPLATE_DIR / f"fork-generated-{cap.slug.replace('_', '-')}.json"
        if args.dry:
            print("DRY", path)
            continue
        path.write_text(json.dumps(payload, indent=2) + "\n")
        written += 1

    print(f"Generated {written} template(s) into {TEMPLATE_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
