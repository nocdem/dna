# Nodus light storage node — Linux package

This package installs the light storage node (`nodus-light storage`) on a
Debian or Ubuntu computer. It keeps files for the Nodus network and is paid
for it. It does not run the whole chain, so a home computer or a small server
is enough.

Most people do not use this package directly. They run one command, which
builds and installs it:

    curl -fsSL https://nodusnetwork.io/install-light.sh | sudo bash

The same command updates the node later. The key and the data stay.

## What you need

- A public IPv4 address of your own (not one shared with other customers).
- A router where you can forward TCP port 4004 to this computer.
- A computer that stays on and connected.
- Free disk space: 150 GB or more.
- A wallet in Nodus Connect (https://connect.nodusnetwork.io). It holds the bond
  and receives the pay. The program never holds money.

A full Nodus node cannot be on the same computer: both need port 4004. The
installer stops and says so.

## Install from this package

    sudo ./install-light.sh

`--dry-run` shows what it would do and changes nothing. It makes the user
`nodus-light`, the folder `/var/lib/nodus-light`, and the node's key. It never
overwrites a key and never deletes anything.

## Steps after the install

1. **Back up the folder `/var/lib/nodus-light/identity`** to a place that is not
   this computer. It is the node's key. A lost key cannot be replaced.
2. Forward TCP port 4004 in your router to this computer. If this computer has
   a firewall, allow 4004 (`sudo ufw allow 4004/tcp`).
3. Check the port: `sudo nodus-light-storage check`
4. In Nodus Connect open More -> Nodus -> "Become a storage node". Copy the part
   of the command that begins `nodus-consent-v1:storage:`.
5. Sign it: `sudo nodus-light-storage consent <that part>`. Compare the key it
   shows with the one the page shows. Paste the signed text into Nodus Connect.
   After the signing the node is switched on and starts at every boot.

## The helper command

    sudo nodus-light-storage status      what the node is doing now
    sudo nodus-light-storage check       is port 4004 open
    sudo nodus-light-storage consent <code>
    sudo nodus-light-storage start       switch on: now and at every boot
    sudo nodus-light-storage stop        this is not leaving the network
    sudo nodus-light-storage log [-f]
    sudo nodus-light-storage key         the key fingerprint and its folder

`check`, `consent` and `key` stop the node for a moment and start it again.

## If you copy the key back from a backup

Stop the node (`sudo nodus-light-storage stop`), put the folder back as
`/var/lib/nodus-light/identity`, then:

    sudo chown -R nodus-light:nodus-light /var/lib/nodus-light/identity
    sudo nodus-light-storage start

A node that is registered already needs no new consent.

## Leaving and removing

Stopping the node is not leaving: the bond stays locked and the node fails its
checks. To leave, use Nodus Connect -> More -> Nodus first. After the exit the
node says that you may remove the folder.

To remove it by hand (after leaving):

    sudo systemctl disable --now nodus-light-storage
    sudo rm /etc/systemd/system/nodus-light-storage.service
    sudo rm /usr/local/bin/nodus-light /usr/local/bin/nodus-light-storage
    sudo systemctl daemon-reload

The folder `/var/lib/nodus-light` (with the key) and the user `nodus-light` are
yours to remove after that. Remove the folder only if you do not need the key
any more.

More: `nodus/docs/STORAGE_NODE.md`, "Light storage node on Linux".
