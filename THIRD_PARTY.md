# External tools and licensing
No external executable or JAR is included in this source archive. Obtain tools from official sources and review their exact version's licenses, notices and redistribution terms before publishing binaries. This document is not a completed license audit.

| Tool | Source / setup |
|---|---|
| ADB | https://developer.android.com/tools/releases/platform-tools — extract into platform-tools/ |
| APKSigner | https://developer.android.com/tools/apksigner — SDK Build-Tools lib/apksigner.jar into Tools/ |
| Java | https://adoptium.net/ — Java 17 on PATH |
| ClamAV | https://www.clamav.net/downloads — optional Setup-ClamAV.ps1 with verified extracted distribution |
| YARA | https://github.com/VirusTotal/yara — optional CLI and trusted rules |
| Defender | Windows component, optional consent; not redistributed |
| Python / Androguard | https://www.python.org/ and https://github.com/androguard/androguard — see Tools/EngineSetup.txt |
| APKiD / Quark / FlowDroid | https://github.com/rednaga/APKiD ; https://github.com/quark-engine/quark-engine ; https://github.com/secure-software-engineering/FlowDroid — experimental adapters |

Keep upstream notices. Do not assume the project's GPL license covers external tools. The original user-supplied APKSigner JAR was not independently authenticated and is intentionally excluded.
