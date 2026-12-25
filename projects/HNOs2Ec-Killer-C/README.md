# HNOs2Ec-Killer-C

C user-mode BYOVD project for `HNOs2Ec.sys` (HONOR PCManager).

## Driver

- Driver: `HNOs2Ec.sys`
- LOLDrivers: `<paste LOLDrivers URL>`
- SHA-256: `<paste SHA-256>`
- Device: `\\.\HNOs2EcX64`
- IOCTL: `0x22400C`
- Input: 4-byte PID (DWORD)

Drivers are not included. Download from LOLDrivers, verify SHA-256, and place
`HNOs2Ec.sys` next to the built EXE.

## Build

Open `HNOs2Ec-Killer-C.sln` in Visual Studio 2026:
- `Release | x64`: ClangCL + OLLVM 16
- `Debug | x64`: MSVC v145

Output: `x64\Release\HNOs2Ec-Killer-C.exe`

## Usage (lab VM, Administrator)

```cmd
HNOs2Ec-Killer-C.exe
HNOs2Ec-Killer-C.exe --attach
HNOs2Ec-Killer-C.exe --once
