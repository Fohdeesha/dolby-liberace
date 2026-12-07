# Dolby Liberator

Unlocks a Dolby Voice Hub over the network so you can boot whatever you like on
it. Nothing to open up, no display, no keyboard. Works on units that turn up
with BIOS Lock on, which is all of them.

Download it, double-click it, press Unlock. The only option is whether to write
a debug log.

Takes about ten minutes, most of it reading the 16 MB chip back after each write
to check it. Press it again on a unit that's already done and it writes nothing.

## What it does

- clears the setup password
- turns Secure Boot off
- turns BIOS Lock off
- rebuilds two firmware modules so none of that comes back when the coin cell dies
- updates the CPU microcode, 0xC2 (2017) to 0xF0 (2021)
- adds a one-shot USB-first boot entry so next boot is your OS installer usb key

It saves the unit's own 16 MB BIOS next to the program before writing anything,
and reads every byte back off the chip afterwards. It doesn't touch the ME, the
flash descriptor, the GbE region, the eMMC or the TPM.

Windows and Linux do exactly the same thing. LongSoft don't ship a Linux
UEFIReplace, so this builds one from their `old_engine` source and links it
statically - same version as the Windows one, and the rebuilt firmware comes out
byte for byte identical on both, which the tests check against known-good
images.

## Commands

    dolby-liberator.exe                        the window, same as double-clicking
    dolby-liberator.exe --yes                  the button, without the window
    dolby-liberator.exe unlock 192.168.1.220 --yes      if you'd rather name it

Leave the address off any command and it sweeps the subnet for a unit, which is
what the button does. Nothing but flags means `unlock`, so `--yes --debug` on
its own finds a unit, unlocks it and writes a log.

| | |
|---|---|
| `scan` | find units on this subnet |
| `ask` | what the unit says about itself. No credentials needed |
| `info` | the same from outside: certificate, ports, MAC |
| `unlock` | the one button |
| `stockcheck` | what state a unit is in. Writes nothing |
| `restore` | put the BIOS region back from a reference image |
| `reboot` | restart a unit. Also the cure for a sulking shell |
| `bootorder` | show it, make USB first, or put it back |
| `microcode` | show what the BIOS carries, or update it on its own |
| `sh` | run something as root on the hub |
| `diagnose` | dump everything about a unit into one file to send on. Writes nothing to it |
| `where` | the folders it uses |

Flags worth knowing on `unlock`: `--no-microcode`, `--no-boot-order`,
`--mode nvram`, `--no-reboot`, `--password X`, `--debug`, and `--no-write` to
work out the patch and stop.

The window does several units at once. One copy at a time per unit, though - a
second gets turned away rather than reading the flash while the first writes it.

## Where it puts things

Next to the program, because that's where people look:

    dolby-liberator-backups/K0002213-original.bin   the unit's own flash, never overwritten
    dolby-liberator-20261205-0917.log               only if you ticked the box

That backup is the first read ever taken of the unit and it's what `restore`
writes back, so there's always a way home. Working copies go in
`%LOCALAPPDATA%\dolby-liberator\` or `~/.local/share/dolby-liberator/` and get
deleted when a run works. `where` prints the lot.

**The debug log has the unit's CLI password and power user key in it.** That's
deliberate, so it's worth sending to someone when something goes wrong. Read it
before you do.

## Passwords

If the CLI password isn't one the tool knows, it sets one itself over the hub's
control channel, which asks for no credentials. It tells you when it does,
because the old one can't be read back. Use `--password` if you know it.

## If it goes wrong

- **It sits there saying nothing after the payload line.** The unit has to open
  a connection *back* to your machine on **tcp/8399**, and your firewall is
  almost certainly blocking it. The tool now says so after about 25 seconds and
  keeps waiting, so you can open the port and let it carry on:

      Windows (admin PowerShell)
        New-NetFirewallRule -DisplayName dolby-liberator -Direction Inbound -Protocol TCP -LocalPort 8399 -Action Allow

      Linux
        sudo ufw allow 8399/tcp
        sudo firewall-cmd --add-port=8399/tcp
        sudo iptables -I INPUT -p tcp --dport 8399 -j ACCEPT

  That's the only port that has to be open - everything else is outbound to the
  unit. `--port N` moves it if 8399 is taken. Nothing's been written to the unit
  at that point.
- **It waits forever on a unit that was never set up.** Some arrive with their
  out-of-box setup unfinished, and those run no app at all - the browser holds
  no page, so there's nothing for the payload to attach to and no amount of
  waiting helps. The tool spots that now, tells the unit its setup is done,
  points its app at a page it serves itself and carries on. Nothing to pass,
  and it puts the settings back afterwards.
- **The shell being awkward** - normal, and not a failure. The hub has a handful
  of shell slots and holds each one for three minutes. The tool tries twice,
  reboots the unit over its control channel, and starts again. Still nothing
  written.
- **"N of M byte changes did not take"** - nothing's corrupted. Run it again and
  it carries on from where it stopped.
- **Stuck** - `dolby-liberator reboot <address>` needs no credentials and no
  shell. Failing that, hold R at power-on to factory reset it, which puts the
  CLI password back to 1739.

## When it doesn't work on a unit

    dolby-liberator diagnose 192.168.1.220

Writes one file next to the program with everything worth knowing: what answers
on the unit, what its control channel publishes and how that compares to the
firmware this was built against, the output of a handful of read-only shell
commands including the full command list, whether a payload is already stored,
and whether anything connects back while it watches.

It writes nothing to the unit - no flash, no settings, no password, and it does
not turn developer mode on. It uses one shell session, because those are the
scarcest thing the hub has.

Send that file. It has nothing in it the unit doesn't already tell anyone who
asks.

## Building

    build\build-windows.ps1
    build/build-linux.sh

PyInstaller, one file each. Builds go in `C:\work\` or `/tmp`, never the user
profile.

`build/build-uefitool-linux.sh` rebuilds the two UEFITool binaries that ship in
`liberator/blobs/uefitool-linux/`, if you ever want to check them yourself. You
don't need it to build the tool - they're already in the tree.

## Tests

Ten suites, none of which need hardware or a network:

    for f in tests/test_*.py; do python -I "$f"; done

And one that does:

    python -I tests/cycle.py HOST REFERENCE.bin 3

It restores a unit, unlocks it, checks it really is unlocked, and repeats. Set
`LIBERATOR_EXE` to make it drive the built binary instead of the source - that's
the only way to know the thing people actually download works.
