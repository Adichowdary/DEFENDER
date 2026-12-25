# DEFENDER Local Python Native Messaging Agent

A zero-dependency Python 3 standard-library Native Messaging host for Google Chrome on Windows 11.

## Supported Stage 3.2 Messages
- `PING`
- `GET_AGENT_STATUS`
- `GET_AGENT_VERSION`

## Installation (Windows 11, No Admin Required)
```powershell
powershell -ExecutionPolicy Bypass -File .\native_host\install_host.ps1
```

## Uninstallation
```powershell
powershell -ExecutionPolicy Bypass -File .\native_host\uninstall_host.ps1
```

## Running Agent Unit Tests
```powershell
python -m unittest discover -s tests -v
```

## Unpacked Extension ID Note
Chrome derives an unpacked extension's ID (`eigojejgianmfgapcgpjjjdihmpomjia`) from its filesystem path when no `"key"` is set in `manifest.json`. Moving the folder or loading on another machine will generate a different ID unless `"allowed_origins"` in `defender_native_host.json` is updated or a pinned `"key"` is used.
