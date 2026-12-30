# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""The ClamAV options that make sense on a scanner stick, for the Settings page.

Left out on purpose: network, logging, account and live-monitoring options, which have no
use here, VirusEvent, which runs commands, and AlertExceedsMax, which must stay on because
ZeroSector Scanner uses it to report files that were not scanned completely.
"""
import re
import subprocess

MB = 1 << 20
# Switch: (name, standard, label, explanation)
# Number: (name, standard, label, explanation, lowest, highest, multiplier for clamd)
GROUPS = [
    ("What to look inside", "Turning these off makes scans faster, but malware inside such files can be missed.", [
        ("ScanArchive", True, "Archives and compressed files", "ZIP, RAR, 7z, CAB and others."),
        ("ScanPE", True, "Windows programs", "Unpacks and analyses EXE and DLL files."),
        ("ScanELF", True, "Linux programs", "Analyses ELF files."),
        ("ScanOLE2", True, "Office documents and MSI installers", "Older Office formats, macros and MSI files."),
        ("ScanXMLDOCS", True, "Newer Office documents", "XML-based documents, such as DOCX and XLSX."),
        ("ScanOneNote", True, "OneNote files", "OneNote files are often used to spread malware."),
        ("ScanPDF", True, "PDF files", "Decodes the contents of PDF files."),
        ("ScanMail", True, "E-mail files", "Reads messages and attachments one by one."),
        ("ScanHTML", True, "Web pages and scripts", "Decodes HTML and JavaScript."),
        ("ScanSWF", True, "Flash files", ""),
        ("ScanHWP3", True, "Hangul documents", "HWP files, common in Korea."),
        ("ScanImage", True, "Pictures", "Analyses image files."),
        ("ScanImageFuzzyHash", True, "Recognise known malicious pictures", "Compares pictures with those used in malicious documents."),
    ]),
    ("What to report", "Files reported only because of the options that are normally off are never moved automatically. You decide.", [
        ("HeuristicAlerts", True, "Suspicious files, not only known malware", "Uses rules as well as known malware."),
        ("PhishingSignatures", True, "Known phishing messages", ""),
        ("PhishingScanURLs", True, "Suspicious links in e-mail", ""),
        ("Bytecode", True, "Advanced detection programs from ClamAV", "Turning this off misses many newer threats."),
        ("DetectPUA", False, "Potentially unwanted programs", "Adware, hacking tools and similar. Causes many more reports."),
        ("AlertOLE2Macros", False, "Every Office document with macros", "Also reports harmless documents."),
        ("AlertEncryptedArchive", False, "Encrypted archives", "Their contents cannot be scanned."),
        ("AlertEncryptedDoc", False, "Encrypted documents", "Their contents cannot be scanned."),
        ("AlertBrokenExecutables", False, "Damaged programs", "Also reports harmless files."),
        ("AlertBrokenMedia", False, "Damaged pictures", "Also reports harmless files."),
        ("AlertPhishingSSLMismatch", False, "Links that hide a different secure address", "Can cause false alarms."),
        ("AlertPhishingCloak", False, "Links with a disguised address", "Can cause false alarms."),
        ("AlertPartitionIntersection", False, "Disk images with overlapping partitions", ""),
        ("StructuredDataDetection", False, "Files with credit card or US social security numbers", "Finds private data, not malware."),
        ("StructuredMinCreditCardCount", 3, "Card numbers needed in one file", "", 1, 1000, 1),
        ("StructuredMinSSNCount", 3, "Social security numbers needed in one file", "", 1, 1000, 1),
        ("StructuredCCOnly", False, "Count credit cards only", "Leaves out debit and store cards."),
    ]),
    ("Limits", "Higher limits scan more, but need more time and memory. Files over a limit are listed in the report.", [
        ("MaxFileSize", 500, "Largest file (MB)", "Larger files are not scanned completely.", 1, 2000, MB),
        ("MaxScanSize", 500, "Most data per file, after unpacking (MB)", "", 1, 4000, MB),
        ("MaxScanTime", 300, "Longest time per file (seconds)", "", 5, 7200, 1000),
        ("MaxFiles", 10000, "Most files in one archive", "", 1, 1000000, 1),
        ("MaxRecursion", 17, "Archives inside archives, levels", "", 1, 100, 1),
    ]),
    ("Expert", "The standard values suit almost everyone.", [
        ("HeuristicScanPrecedence", False, "Stop at the first suspicious sign", "Faster, but may show a less exact name."),
        ("OfficialDatabaseOnly", False, "Use only ClamAV's own signatures", "Ignores signature files you added to the stick."),
        ("DisableCertCheck", False, "Do not check program signatures", "Also reports malware in programs with a trusted signature. More false alarms."),
        ("MaxEmbeddedPE", 40, "Look for hidden programs in files up to (MB)", "", 1, 2000, MB),
        ("MaxHTMLNormalize", 40, "Largest web page to decode (MB)", "", 1, 500, MB),
        ("MaxHTMLNoTags", 8, "Largest decoded web page (MB)", "", 1, 500, MB),
        ("MaxScriptNormalize", 20, "Largest script to decode (MB)", "", 1, 500, MB),
        ("MaxZipTypeRcg", 1, "Recheck the type of ZIP files up to (MB)", "", 1, 500, MB),
        ("MaxPartitions", 50, "Most partitions in a disk image", "", 1, 1000, 1),
        ("MaxIconsPE", 100, "Most icons checked in a program", "", 1, 10000, 1),
        ("BytecodeTimeout", 10, "Longest time for a detection program (seconds)", "", 1, 600, 1000),
        ("PCREMatchLimit", 100000, "Pattern matching steps", "", 1000, 10000000, 1),
        ("PCRERecMatchLimit", 2000, "Pattern matching depth", "", 100, 100000, 1),
        ("PCREMaxFileSize", 100, "Pattern matching in files up to (MB)", "", 1, 2000, MB),
    ]),
]
ALL = {o[0]: o for _, _, options in GROUPS for o in options}


def valid(name, value):
    if name not in ALL:
        return False
    o = ALL[name]
    if isinstance(o[1], bool):
        return isinstance(value, bool)
    return isinstance(value, int) and not isinstance(value, bool) and o[4] <= value <= o[5]


def supported():
    """Options this engine version knows, so that a newer or older engine still starts."""
    try:
        run = subprocess.run(["clamconf", "--generate-config=clamd.conf"], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return set(ALL)
    names = set(re.findall(r"^#?([A-Z]\w+) ", run.stdout.decode("utf-8", "replace"), re.M))
    return names & set(ALL) if "MaxThreads" in names else set(ALL)


def config(base, changed):
    """clamd.conf text: base with every option above set to its chosen or standard value."""
    lines = [x for x in base.splitlines() if x.split(" ")[0] not in ALL]
    for name in sorted(supported()):
        o = ALL[name]
        value = changed.get(name, o[1])
        lines.append(f"{name} {('yes' if value else 'no') if isinstance(value, bool) else value * o[6]}")
    return "\n".join(lines) + "\n"


def describe(changed):
    """Changed options for the report."""
    return [f"{ALL[n][2]}: {('on' if v else 'off') if isinstance(v, bool) else v}" for n, v in changed.items()]
