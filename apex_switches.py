"""Built-in APEX V2 switch catalogue.

These switches used to be generated inside the Android client (switches.lua).
They are now seeded into the encrypted `switches` table so the admin dashboard
is the single source of truth and the app only renders what the server sends.

Seeding is idempotent and never overwrites an existing row: an admin can edit,
hide or extend the seeded switches from the dashboard.
"""
from __future__ import annotations

from copy import deepcopy

# Execution hashes used by Applier.holoPatch().
HOLO_OLD = "a556904173b3c9f4bbda0fc38d2e760a"
PINK_OLD = "f00cef0f0b1ba2647be6f2e521768a72"

PACKAGES = {
    "FFMAX": "com.dts.freefiremax",
    "FFI": "com.garena.game.ffi",
}

# Display order / titles of the dashboard sections. Unknown categories are
# still shown under a generated title by the dashboard.
SWITCH_SECTIONS = {
    "memory": {"label": "Memory", "description": "Built-in live memory patches (server-signed grant required)."},
    "location": {"label": "Location", "description": "Pdcache hash switches for the Location tab."},
    "holo": {"label": "Hologram", "description": "Legacy hologram action, hidden by the floating UI."},
}

_BASE_FIELDS = {
    "url": "",
    "offUrl": "",
    "offPath": "",
    "path": "",
    "paidPath": "",
    "replaceName": "",
    "requiredTier": "free",
    "access": "FREE + PAID",
    "enabled": True,
}


def _switch(**values):
    row = deepcopy(_BASE_FIELDS)
    row.update(values)
    return row


def seeded_switches() -> dict[str, dict]:
    """Return the built-in switch rows keyed by id (ordered for display)."""
    rows: dict[str, dict] = {}

    # Memory: 3 built-in patches for each supported game.
    memory_defs = (
        ("aim_awm", "AIM AWM", "Sniper Scope Lock"),
        ("fast_switch", "FAST SWITCH", "FastSwitch"),
        ("fast_reload", "FAST RELOAD", "FastReload"),
    )
    order = 20
    for tab in ("FFMAX", "FFI"):
        for base_id, label, subtitle in memory_defs:
            sid = f"{base_id}_{tab.lower()}"
            rows[sid] = _switch(
                label=label,
                subtitle=subtitle,
                action="mempatch",
                category="memory",
                tab=tab,
                pkg=PACKAGES[tab],
                holoOld="",
                order=order,
            )
            order += 1

    # Location: WHITE / PINK per game, using the legacy pdcache hashes.
    order = 10
    for tab in ("FFMAX", "FFI"):
        for prefix, label, old_hash in (
            ("white", "WHITE", HOLO_OLD),
            ("pink", "PINK", PINK_OLD),
        ):
            sid = f"{prefix}_location_{tab.lower()}"
            rows[sid] = _switch(
                label=f"{label} LOCATION [{tab}]",
                subtitle=tab,
                action="locholo",
                category="location",
                tab=tab,
                pkg=PACKAGES[tab],
                holoOld=old_hash,
                order=order,
            )
            order += 1

    # Hologram: present in the local client fallback (hidden by the UI tab filter).
    for order, (sid, tab) in enumerate((("holo", "FFMAX"), ("holo_ffi", "FFI")), start=30):
        rows[sid] = _switch(
            label="WHITE HOLOGRAM",
            subtitle="Premium mod",
            action="holo",
            category="holo",
            tab=tab,
            pkg=PACKAGES[tab],
            holoOld=HOLO_OLD,
            order=order,
        )

    return rows
