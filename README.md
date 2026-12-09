# Android Security Advisor — V0.6.8.5
**Understand. Detect. Protect Yourself.** | Developed by Mohamed Salah

[العربية](README_AR.md) · [Privacy](PRIVACY.md) · [Security](SECURITY.md) · [Changes](CHANGELOG.md) · [Dependencies](THIRD_PARTY.md)

Free Windows desktop application for authorized Android security and privacy analysis. The project grew out of manual behavioral investigations that began in 2010, helping people understand unexpected phone activity and preserve useful information for competent authorities.

## Features
- ADB system snapshots and live polling, sensor events, camera/torch and microphone context, timeline, network UID mapping and evidence views.
- App monitor: select installed packages and Android profiles; compare before/after AppOps and audio evidence.
- System security indicators, local scan history, report import/export and comparison.
- Deep APK inspection, hashes, signature verification and optional local ClamAV, YARA, Defender and Androguard analysis.
- Experimental APKiD, Quark and FlowDroid adapters; raw outputs are not validated malware verdicts.
- Optional IP ownership lookup and manual VirusTotal browser actions. No VirusTotal API integration.
- Arabic and English UI.

## Build on Windows
1. Install Visual Studio 2022 with .NET desktop development and .NET 8 SDK.
2. Obtain ADB and APKSigner as described in [THIRD_PARTY.md](THIRD_PARTY.md). Java 17 is required for APK signature verification. Optional engines are not bundled.
3. Open `AndroidSecurityAdvisor.sln`, select Release, and build; or run `dotnet build AndroidSecurityAdvisor.csproj -c Release`.
4. Publish with `dotnet publish AndroidSecurityAdvisor.csproj -c Release -r win-x64 --self-contained false -o artifacts/publish`. Users need .NET 8 Desktop Runtime. Distribute the full output directory, not only the EXE.
5. Enable USB debugging on your own or authorized Android device, connect USB, approve the device prompt, and select a scan. Disable USB debugging when finished if not needed.

## Limitations
ADB visibility varies by Android version and manufacturer. Camera access does not establish photo capture; historical PIDs may be reused; IP ownership is not attribution. No finding guarantees safety or proves compromise by itself. This tool does not remove malware. Preserve evidence before resetting or flashing official firmware, and secure affected accounts separately. Experimental engines require Windows integration testing. No validated full taint parser, native disassembly or SQLite cache.

## License
Project-owned source: GPL-3.0-only, copyright © 2026 Mohamed Salah, subject to the owner's confirmation before publication. Third-party tools have separate licenses. See LICENSE and THIRD_PARTY.md.

Official website: https://glintweb.com/android-security-advisor/
