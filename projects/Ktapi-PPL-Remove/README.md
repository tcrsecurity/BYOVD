# Ktapi-PPL-Remove

A C++ user-mode BYOVD research tool that removes or changes the PPL protection byte (`_EPROCESS.Protection` / `PsProtection`) of a target Windows process using `ktapi.sys` arbitrary physical memory read/write.

> **For authorized lab and educational use only.** Run only in an isolated VM with snapshots.

## How it works

The tool follows the `Eneio64PPL` technique and uses `ktapi.sys` as the physical memory read/write primitive:

1. Loads `ktapi.sys` as kernel service `KtapiPPL` (or uses `--attach` if already loaded) and opens `\\.\ktapi`.
2. Resolves the `ntoskrnl` base with `EnumDeviceDrivers` (same approach as `Eneio64PPL`).
3. Finds CR3 by scanning the Low Stub (first 1 MB physical RAM) for `nt!HalpLMStub` (`ntBase + 0x41E2E0` for Windows 11 21H2, fallback `0x6A0590` for 24H2) and reading CR3 at `LowStub + 0x30`.
4. Leaks the target process's KTHREAD via `NtQuerySystemInformation(SystemHandleInformation)`, matching the target PID and `ObjectTypeIndex == 8` (Thread).
5. Reads the `EPROCESS` pointer at `KTHREAD + 0x220`, computes `EPROCESS + PsProtection offset` (default `0x87A`), translates it to a physical address through the page tables, and writes the new protection byte (default `0x00` = no protection).
6. Reads the byte back to verify, flushes the mapped views, closes the device, and removes the driver service.

## Driver: ktapi.sys

`ktapi.sys` (Kontron) is **not downloaded automatically**. You can download it from driver section of this repo. Place the matching `ktapi.sys` file next to `Ktapi-PPL-Remove.exe`.

| Item | Value |
|---|---|
| Driver | `ktapi.sys` (Kontron) |
| SHA-256 | `7EE17EFEF04BB7C9DE90D5210263ED6993F867E5A11F86E65E3BB1362C7DE237` |
| Device | `\\.\ktapi` |
| IOCTL `0x82007000` | Map arbitrary physical address to a user-mode view (`interface_type = 0xFFFFFFFF` makes `HalTranslateBusAddress` return the address unchanged) |
| IOCTL `0x82007100` | Unmap view |

Verify the sample hash before use:

```powershell
Get-FileHash .\ktapi.sys -Algorithm SHA256
```

`ktapi.sys` is listed on [LOLDrivers](https://www.loldrivers.io/). Check its current status against Microsoft's vulnerable driver blocklist and HVCI on the target VM before use.

## Build

Open `Ktapi-PPL-Remove.sln` in Visual Studio 2026 with the Desktop development with C++ workload and Windows SDK.

| Configuration | Toolset | Obfuscation | Output |
|---|---|---|---|
| `Release \| x64` | MSVC `v145` | None — no OLLVM required | `x64\Release\Ktapi-PPL-Remove.exe` |
| `Release-OLLVM \| x64` | `ClangCL` + OLLVM 16 | `-sub`, `-split`, `-fla`, `-bcf` | `x64\Release-OLLVM\Ktapi-PPL-Remove.exe` |
| `Debug \| x64` | MSVC `v145` | None | `x64\Debug\Ktapi-PPL-Remove.exe` |

`Release-OLLVM` uses OLLVM 16 configured in `Directory.build.props`. Adjust `LLVMInstallDir` and `LLVMToolsVersion` there to match your local OLLVM/ClangCL installation, and make sure the matching `lib\clang\<version>\include` folder exists.

The source uses C headers (`Windows.h`, `winternl.h`, `psapi.h`, `tlhelp32.h`, `stdio.h`, etc.) instead of C++ STL headers so the Clang 16 / OLLVM 16 build remains compatible with Visual Studio 2026's MSVC STL headers.

## Usage

Run from an **Administrator** command prompt in the same folder as `ktapi.sys`:

```cmd
Ktapi-PPL-Remove.exe -p <PID>
Ktapi-PPL-Remove.exe -n lsass.exe
Ktapi-PPL-Remove.exe -n MsMpEng.exe
```

Remove PPL protection from the process identified by PID or name.

### Options

| Option | Meaning |
|---|---|
| `-p <pid>` | Target process ID |
| `-n <name>` | Target process name (first matching PID) |
| `-v <hex>` | New protection byte in hex (default `0x00` = no protection; e.g. `0x31` = antimalware light, `0x41` = LSA light) |
| `-o <hex>` | Override the `_EPROCESS.Protection` offset |
| `--attach`, `-a` | Driver is already loaded; skip service create/start/stop |
| `-h`, `--help` | Show usage |

### Example output

```text
[*] lsass.exe -> PID 744
[*] Ktapi-PPL-Remove (ktapi.sys physical R/W)
[*] Target PID: 744, Protection value: 0x00, offset: 0x87a (build 22000)
[*] Loading driver service with ktapi.sys
[+] Service 'KtapiPPL' created
[+] ktapi driver started
[+] Opened \\.\ktapi
[+] ntoskrnl base: 0xfffff800...
[*] Searching Low Stub for nt!HalpLMStub (offset 0x41e2e0) = 0xfffff800...
[+] Found Low Stub at physical 0x... (HalpLMStub offset 0x41e2e0)
[+] Leaked CR3: 0x...
[*] Leaking KTHREAD object for PID 744...
[+] Retrieved ... handles
[*] Target's KTHREAD virtual: 0x...
[+] EPROCESS: 0x...
[*] PsProtection physical: 0x..., old value: 0x41
[+] Protection changed: 0x41 -> 0x00
[+] PPL protection update complete for PID 744
[*] Done
```

## Protection offset

The `Protection` byte is a field inside the kernel `_EPROCESS` structure. Its location depends on the Windows build. There is no user-mode API that returns this offset directly. The tool calls `RtlGetVersion` (ntdll) to detect the running build and prints it at startup, and the offsets below are taken from the [Vergilius Project](https://www.vergiliusproject.com/kernels/x64) kernel structure database. The default offset is `0x87A`; pass `-o` to select the offset for a different build.

`RtlGetVersion` returns the real OS version and build number directly from ntdll and is not affected by the application manifest (unlike `GetVersionEx`).

| Windows release | Build | `_EPROCESS.Protection` offset |
|---|---|---|
| Windows Server 2022 21H2 (Iron) | 20348 | `0x87A` |
| Windows 10 2004 / 20H2 / 21H1 / 21H2 / 22H2 | 19041–19045 | `0x87A` |
| Windows 11 21H2 / 22H2 / 23H2 | 22000–22631 | `0x87A` |
| Windows 11 24H2 / 25H2 / 26H2, Windows Server 2025 | 26100–26300 | `0x5FA` |
| Windows 10 1809 / Windows Server 2019 | 17763 | `0x6CA` |

- The tool's default offset is `0x87A`, which matches the `Eneio64PPL` Windows 11 21H2 example and the lab target Windows Server 2022 build 20348.
- For builds with a different offset (for example Windows 11 24H2+ / Server 2025 at `0x5FA`, or Windows Server 2019 at `0x6CA`), or any build not listed, verify on the target VM with WinDbg (`dt nt!_EPROCESS` and find the `Protection` field) and pass the offset with `-o`:

```cmd
Ktapi-PPL-Remove.exe -p <PID> -o 0x5FA
```

Vergilius Project lists the GA snapshot for each release (e.g. `10.0.20348.169` for Server 2022 and `10.0.26100.1742` for 24H2). Cumulative updates within the same build normally keep the same layout, but the exact target VM is the final check.

Using a wrong offset writes to the wrong `_EPROCESS` byte and may have no effect on protection or destabilize the target.


## Notes and limitations

- Requires Administrator privileges to create/start the kernel service.
- Only one copy of `ktapi.sys` can be loaded at a time because the device name `\\.\ktapi` is fixed. A second copy fails with error 183; stop the other service or reboot the VM.
- If the Low Stub scan fails, the `HalpLMStub` offset (`0x41E2E0` / `0x6A0590`) does not match the target build; update the offsets in `main.cpp`.
- If `KTHREAD`/`EPROCESS` lookup fails, verify `KTHREAD->Process` offset `0x220` against the target build's symbols.
- Unprotecting a process only affects that process lifetime; restarting the process or rebooting restores PPL.
- Driver loading, service creation, device access, memory mapping, and IOCTL calls are observable by EDR products such as Microsoft Defender, MDE, and Sense.
- Test only in an authorized isolated lab VM.

## References and credits

- [BlackSnufkin/BYOVD — Ktapi-Killer](https://github.com/BlackSnufkin/BYOVD/tree/main/Ktapi-Killer) for the `ktapi.sys` research and physical R/W technique
- Expel's analysis of The Gentlemen ransomware `ktapi.sys` BYOVD technique
- `Eneio64PPL` course project and [Xacone/Eneio64-Driver-Exploit](https://github.com/Xacone/Eneio64-Driver-Exploit) for the CR3/EPROCESS/PsProtection approach
- [Vergilius Project](https://www.vergiliusproject.com/kernels/x64) for Windows kernel structure offsets (`_EPROCESS.Protection` per build)
- [Microsoft Learn — RtlGetVersion](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlgetversion)
- [LOLDrivers](https://www.loldrivers.io/) vulnerable driver catalog
- [Microsoft vulnerable driver blocklist](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/design/microsoft-recommended-driver-block-rules)
