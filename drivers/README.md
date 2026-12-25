# Drivers

Drivers are not hosted in this repository. Download the matching sample from
LOLDrivers, verify its SHA-256, and place the `.sys` file next to the project EXE.

| Driver | Vendor | CVE | LOLDrivers | SHA-256 | Device | IOCTL | Notes |
|---|---|---|---|---|---|---|---|
| HNOs2Ec.sys | HONOR | — | <LOLDrivers URL> | <SHA-256> | \\.\HNOs2EcX64 | 0x22400C | Verify HVCI/blocklist status |

## How to verify a driver

```powershell
Get-FileHash .\HNOs2Ec.sys -Algorithm SHA256
