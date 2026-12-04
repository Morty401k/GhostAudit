GhostAudit Rust Edition
======================

A Windows network security audit tool with a native graphical interface.
No Python installation is required at runtime; the executable is standalone.

ONLY USE THIS TOOL ON NETWORKS YOU OWN OR HAVE CLEAR PERMISSION TO ASSESS.
The audit will not start until authorization is confirmed. If auto_start is
enabled, the program enables authorization automatically and displays a
warning. Use this option only when you understand and approve that behavior.


STARTING THE PROGRAM
--------------------
Double-click "GhostAudit Rust.exe".

By default, the program starts automatically about 700 ms after opening when
config.json contains "auto_start": true. To disable automatic startup for one
launch, run:

    "GhostAudit Rust.exe" --no-auto

The interface lets you:
- enter a network range in CIDR format (for example, 192.168.1.0/24) or detect
  the local network;
- choose Legacy or Modern host discovery;
- start or stop an audit and view its progress;
- review discovered devices and check results;
- open logs and PDF reports, export JSON results, and save settings.

The optional settings include port selection, Nmap-style flags, pauses between
checks, and automatic startup. Nmap-style flags are intended for advanced users.


CONFIGURATION
-------------
config.json is stored beside the executable. Its existing Italian field names
and mode values are kept for compatibility with existing configurations:

{
  "language": "EN",
  "rete": "",
  "porte": "21,22,23,80,139,443,445,3389,8080",
  "nmap_options": "-sV -O -T4",
  "modalita_scan": "vecchia",
  "auto_start": true,
  "autorizzato": false,
  "porte_extra": [],
  "pausa_scenari": 2.0,
  "telegram_token": "",
  "telegram_chat_id": ""
}

- "language" accepts "EN" or "IT" and controls the interface, activity log,
  and PDF report language. It defaults to "EN" when omitted or invalid. You
  can also change the language in the interface and save the setting.
- An empty "rete" value detects the local network and its subnet mask.
- "modalita_scan" accepts "vecchia" (Legacy, the default) or "nuova" (Modern).
- "pausa_scenari" sets the pause in seconds between checks.
- "telegram_token" and "telegram_chat_id" are reserved for a future integration.
- "autorizzato" records the authorization setting. Automatic startup enables
  authorization automatically when configured to do so.

JSON result field names such as "dispositivi" and "scenari", legacy scenario
IDs, and internal sentinel values are retained for compatibility in both
languages. Italian labels use standard networking and cybersecurity terms;
for example, SSH checks report service reachability and clearly state that
authentication is not attempted.


HOST DISCOVERY MODES
--------------------
LEGACY (default)
  - Reads the ARP cache.
  - Checks common discovery ports using parallel TCP connections.
  - Uses ping as a fallback if ARP and TCP checks find no hosts.
  - Uses these common ports by default: 21, 22, 23, 80, 139, 443, 445, 3389,
    and 8080.

MODERN (optional)
  - Combines ARP, TCP and ICMP probes.
  - Uses passive discovery protocols such as mDNS, SSDP, LLMNR, and NBNS.
  - Attempts to identify hostnames and devices that are not in the ARP cache.

Both modes can identify device vendors using the included IEEE OUI database,
look up hostnames, check selected ports, read service banners, and estimate an
operating system from available indicators. Operating-system identification is
an estimate, not a definitive result.


SUPPORTED NMAP-STYLE OPTIONS
----------------------------
  -sT                 TCP connect scan (default)
  -sS                 Simulated stealth mode (TCP connect with shorter timeout)
  -sV                 Identify services and versions from available banners
  -O                  Estimate the operating system
  -Pn                 Skip host discovery
  -A                  Alias for -sS -sV -O
  -T0 through -T5      Timing profiles
  -v / -vv             Increase log verbosity
  -p 22,80,8000-8080   Select ports and port ranges


SECURITY CHECKS
---------------
1. Port Exposure Check
   Attempts TCP connections to selected ports and records ports that respond.

2. SMB Service Reachability Check
   Checks whether SMB on port 445 is reachable. It does not enumerate shared
   folders.

3. SSH Service Reachability Check
   Checks whether SSH on port 22 is reachable. It does not attempt to sign in;
   any credential attempts shown in results are simulations only.

4. Synthetic HTTP Transfer Check
   Creates a synthetic JSON test file and sends a test HTTP request to
   http://IP/upload. It does not use real documents or personal data.

These checks do not confirm whether an IDS, antivirus product, or other
monitoring system detected an event. A result is an indicator, not a complete
security assessment.


OUTPUT FILES
------------
logs\audit_<session>.log              Readable activity log
logs\audit_<session>.json             Structured log events
logs\risultati_<session>.json         Devices, checks, and statistics
reports\ghostaudit_audit_report_<session>.pdf
                                      Summary, devices, check results,
                                      recommendations, and limitations

The PDF report is generated directly in Rust and uses ASCII-compatible text.
JSON field names remain in Italian for compatibility; explanatory text is in
English.


BUILD REQUIREMENTS
------------------
Rust (rustup) is required to build the program. The Windows build was verified
with the GNU toolchain:

    rustup toolchain install stable-gnu
    rustup default stable-gnu

The MSVC toolchain requires Visual Studio Build Tools with the C++ linker. If
the MSVC linker is unavailable, use stable-gnu.

GNU toolchain note: some dependencies require a working GNU dlltool and
assembler. A complete MinGW-w64 installation with msvcrt libraries is
recommended (for example, winlibs: https://winlibs.com/). The build script
searches for MinGW-w64 automatically. You can set GHOSTAUDIT_DLLTOOL to choose
a specific dlltool executable.

Build using:

    build_windows.bat

Or run:

    set PATH=%USERPROFILE%\.cargo\bin;%PATH%
    cargo build --release
    copy /Y target\release\ghostaudit_rust.exe "GhostAudit Rust.exe"

With the GNU toolchain, Rust's bundled linker is located under:
  <sysroot>\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained


FILES
-----
GhostAudit Rust.exe    Standalone executable
config.json            Application settings
oui.txt.gz             Compressed IEEE OUI database
README.txt             This guide
build_windows.bat      Windows build script
src\                   Rust source code


KNOWN LIMITATIONS
-----------------
- -sS is simulated; a true SYN scan requires raw sockets and elevated privileges.
- -sV can only identify information exposed in service banners.
- Operating-system identification is heuristic, not a full TCP/IP fingerprint.
- SSH checks do not perform real logins or validate passwords.
- SMB checks confirm service reachability only; shared-folder enumeration is
  not included.
- Telegram fields exist in the configuration, but sending messages is not
  implemented in this version.
