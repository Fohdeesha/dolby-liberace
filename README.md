# Dolby Liberator

Unlocks a Dolby Voice Hub over the network so you can boot whatever you like on
it. Nothing to open up, no display, no keyboard. Works on units that turn up
with BIOS Lock on, which is all of them.

## Run it

**Double-click it and press Unlock.** The only option is whether to write a
debug log.

From a terminal instead:

    dolby-liberator.exe --yes                        find a unit and unlock it
    dolby-liberator.exe unlock 192.168.1.220 --yes   name it yourself
    dolby-liberator.exe --yes --debug                same, plus a log worth sending

On Linux it's `chmod +x dolby-liberator-*-linux-x86_64` and then the same
commands. No root needed on your end.

**Open inbound tcp/8399 on your machine first** - the unit calls back on it, and
a closed port is the one thing that actually goes wrong:

    Windows, admin  New-NetFirewallRule -DisplayName dolby-liberator -Direction Inbound -Protocol TCP -LocalPort 8399 -Action Allow
    Linux           sudo ufw allow 8399/tcp

About ten minutes, most of it reading the 16 MB chip back to check every byte.
Press it again on a unit that's already done and it writes nothing.

## What it does

- clears the setup password
- Secure Boot off, BIOS Lock off
- rebuilds two firmware modules so neither comes back when the coin cell dies
- CPU microcode 0xC2 (2017) to 0xF0 (2021)
- one-shot USB-first boot, so the next boot is your installer

It saves the unit's own 16 MB BIOS beside the program before writing anything
and reads every byte back off the chip afterwards. It never touches the ME, the
flash descriptor, the GbE region, the eMMC or the TPM. If it doesn't know the
unit's CLI password it sets one itself over the hub's control channel, which
asks for no credentials, and tells you - the old one can't be read back. Use
`--password` if you know it.

## Where things land

Beside the program, because that's where people look:

    dolby-liberator-backups/K0002213-original.bin   the unit's own flash, never overwritten
    dolby-liberator-20261206-0917.log               only if you asked for one

That backup is the first read ever taken off the unit and it's what `restore`
writes back. **The log has the unit's CLI password and power user key in it** -
on purpose, so it's worth sending to someone. Read it before you do. `where`
prints every folder it uses.

## The other commands

| | |
|---|---|
| `scan` | find units on this subnet |
| `ask` / `info` | what a unit says about itself. No credentials |
| `stockcheck` | what state it's in. Writes nothing |
| `restore` | put the BIOS region back from a reference image |
| `reboot` | restart a unit. Also the cure for a sulking shell |
| `bootorder` | show it, make USB first, or put it back |
| `microcode` | show what the BIOS carries, or update it |
| `sh` | run something as root on the hub |
| `diagnose` | everything about a unit in one file to send on. Writes nothing |
| `where` | the folders it uses |

Leave the address off any of them and it sweeps the subnet. Worth knowing on
`unlock`: `--no-microcode`, `--no-boot-order`, `--no-reboot`, `--mode nvram`,
and `--no-write` to work the patch out and stop. The window does several units
at once, one copy at a time per unit.

## If it goes wrong

- **Nothing happens after the payload line** - the firewall above. The tool says
  so after 25 seconds and keeps waiting, so open the port and let it carry on.
  Nothing's been written to the unit yet.
- **The shell being awkward** - normal. The hub has a handful of shell slots and
  holds each for three minutes; the tool retries, reboots the unit over its
  control channel and starts again. Still nothing written.
- **"N of M byte changes did not take"** - nothing's corrupted. Run it again and
  it carries on from where it stopped.
- **Properly stuck** - `dolby-liberator reboot <address>` needs no credentials
  and no shell. Failing that, hold R at power-on to factory reset it, which puts
  the CLI password back to 1739.
- **Anything else** - `dolby-liberator diagnose <address>` writes one file with
  everything worth knowing and changes nothing on the unit. Send that.

## Building

    build\build-windows.ps1
    build/build-linux.sh

PyInstaller, one file each, output in `C:\work` or `/tmp`. Both platforms do
exactly the same thing and produce byte-identical firmware, which the tests
check. LongSoft ship no Linux UEFIReplace, so `build/build-uefitool-linux.sh`
builds one from their `old_engine` source - already in the tree, only needed if
you want to check it yourself.

## Tests

    for f in tests/test_*.py; do python -I "$f"; done

Ten suites, no hardware or network. One that needs a unit:

    python -I tests/cycle.py HOST REFERENCE.bin 3

It restores, unlocks, checks it really is unlocked, and repeats. Set
`LIBERATOR_EXE` to point it at the built binary instead of the source - the only
way to know the thing people download works.
