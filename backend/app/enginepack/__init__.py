"""Engine Packs (2.6): antivirus engines separated from the kiosk application.

An Engine Pack is one antivirus engine together with its signature database, run outside the web service
behind a small "shim" that speaks one fixed protocol over a Unix socket (``kmav-shim/1``, see
``protocol.py``). The kiosk talks to every pack the same way through ``PackScanner``
(``backend/app/scanners/pack_scanner.py``), whether the pack runs as a process on the host or inside a
Podman container (``runtime.py``). Every pack is described by a signed manifest (``contract.py``).

2.6.0 ships the contract, the shim, the client, the adapter and the runtime abstraction. Starting packs in
Podman (helper operations, Quadlet units, seccomp/AppArmor) is 2.6.1; building images on the central
console is 2.6.2.
"""
