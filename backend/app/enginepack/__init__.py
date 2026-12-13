"""Engine Packs (2.6): antivirus engines separated from the kiosk application.

An Engine Pack is one antivirus engine together with its signature database, run outside the web service
behind a small "shim" that speaks one fixed protocol over a Unix socket (``kmav-shim/1``, see
``protocol.py``). The kiosk talks to every pack the same way through ``PackScanner``
(``backend/app/scanners/pack_scanner.py``), whether the pack runs as a process on the host or inside a
Podman container (``runtime.py``). Every pack is described by a signed manifest (``contract.py``).

2.6.0 shipped the contract, the shim, the client, the adapter and the runtime abstraction. 2.10 runs container
packs with Incus (``containers.py``, ``system/libexec/kiosk-mav-engine``) and builds them on the central console
(``backend/app/central/engines.py``); see docs/ENGINE-CONTAINERS.md. ``render_quadlet`` stays only for reference.
"""
