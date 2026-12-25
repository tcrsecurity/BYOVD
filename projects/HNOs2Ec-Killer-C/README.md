# HNOs2Ec-Killer-C

A user-mode BYOVD (Bring Your Own Vulnerable Driver) project that uses the
HONOR PCManager driver `HNOs2Ec.sys` to terminate processes from kernel mode,
including protected processes (PPL) such as EDR/AV services.

> **For authorized lab and educational use only.** Run only in an isolated
> VM with snapshots. This tool loads a kernel driver and repeatedly terminates
> configured processes.

## Driver information

| Item | Value |
|---|---|
| Driver | `HNOs2Ec.sys` (HONOR PCManager) |
| SHA-256 | `EBCB856723BD023C7ECB40FC71B3FF2ED3795FA08313F397569866167655DADF` |
| Device | `\\.\HNOs2EcX64` |
| IOCTL | `0x22400C` |
| Input | 4-byte PID (`DWORD`) |
| Effect | Driver terminates the target process in kernel context via `ZwTerminateProcess` |
| LOLDrivers status | Not listed as of 2026-08-15 — **re-check current LOLDrivers / Microsoft blocklist status before use** |

The driver is **not included** in this repository. Download the matching sample
from [LOLDrivers](https://www.loldrivers.io/), verify its SHA-256, and place
`HNOs2Ec.sys` next to the executable as shown below.

## Authentication bypass requirement (important)

`HNOs2Ec.sys` only allows callers whose full executable path matches one of 12
hardcoded HONOR paths (6 executable names × 2 base directories):

| Base directory | Accepted executable names |
|---|---|
| `C:\Program Files\HONOR\PCManager\` | `PCManagerMainService.exe`, `MBAMessageCenter.exe`, `MBAMonitorService.exe`, `PCManager.exe`, `MBALogSampleService.exe`, `HnPerformanceCenter.exe` |
| `C:\Program Files\HONOR\BasicService\` | Same 6 names |

If you run the tool from another path (e.g. Desktop or `C:\Users\Public`),
`CreateFile("\\\\.\\HNOs2EcX64")` is rejected by the driver with error
**537** (`STATUS_VERIFIER_STOP`). To pass the check, rename/copy the tool to one
of the accepted executable names under an accepted directory. This project's
README uses the shortest name, `PCManager.exe`:

```cmd
mkdir "C:\Program Files\HONOR\PCManager"
copy x64\Release\HNOs2Ec-Killer-C.exe "C:\Program Files\HONOR\PCManager\PCManager.exe"
copy HNOs2Ec.sys "C:\Program Files\HONOR\PCManager\"
Source code in this project is licensed under the MIT License. The driver HNOs2Ec.sys remains the property of HONOR and is not redistributed here.
