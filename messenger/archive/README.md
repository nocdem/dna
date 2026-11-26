# Archive Directory

This directory previously contained deprecated legacy code. All contents have been **DELETED** as of 2026-01-08.

## Removed Contents

### imgui_gui/ (DELETED)
**Legacy Desktop GUI**
- Deleted: 2026-01-08
- Previously archived: 2026-01-01
- Replaced by: Flutter UI (`dna_messenger_flutter/`)

### legacy-gui/ (DELETED)
**Qt5 GUI**
- Deleted: 2026-01-08
- Previously archived: 2025-11-21
- Replaced by: Flutter UI (`dna_messenger_flutter/`)

### dht-tools/ (DELETED)
**DHT Debug Tools**
- Deleted: 2026-01-08
- Previously archived: 2026-01-01
- Replaced by: `dna-connect-cli` tool

### legacy-tools/ (DELETED EARLIER)
**Legacy CLI Tools**
- Deleted: 2026-01-01
- Functions migrated to appropriate modules

## Replacement UI recorded on 2026-01-08

The January record directed UI work to **Flutter**:
- Location: `dna_messenger_flutter/`
- Build: `cd dna_messenger_flutter && flutter run`

## Replacement CLI recorded on 2026-01-08

The January record directed testing and debugging to:
- `dna-connect-cli` (built with main project)

These are historical replacement directions, not current development or tool
instructions. DNA Connect and its Flutter app are now EOL; see
[messenger/CLAUDE.md](../CLAUDE.md) and the
[2026-10-01 decision](../../docs/plans/decisions/2026-10-01-dna-connect-eol.md).
Under current messenger instructions and the [root permission rules](../../CLAUDE.md), DNA Connect, libdna and
`dna-connect-cli` are not used as operational tools; chain work uses
`nodus/build/nodus-cli`. This notice does not re-verify the January deletion events.

---

**Last Updated:** 2026-01-08
**Status:** All archived code DELETED
