# Dolby Liberator

Turns a Dolby Voice Hub into an ordinary PC you can boot whatever you like on,
over the network, with nothing to open up and no display attached.

It finds the unit, asks it what it is, logs into its CLI, derives its power user
key from its serial, turns on developer mode, lands a root payload, backs up the
unit's own 16 MB BIOS, works out the patch from **that backup**, writes it, reads
the chip back to check every byte, rebuilds the two firmware modules so the
password cannot come back, brings the CPU microcode up to date, makes a USB stick
the first boot choice, tidies up after itself and reboots.

There is one button and one option. The option is whether to keep a debug log.

On a unit restored to genuine stock that whole sequence takes **about ten
minutes**, most of it reading 16 MB back after each write to check it. Pressing
the button again on a unit that is already done takes eight and writes nothing.

It works on a unit that arrives with **BIOS Lock on**, which is how they all
arrive. Nothing physical is needed.

**One difference between the two builds.** Rebuilding the firmware modules needs
`UEFIExtract` and `UEFIReplace`, and LongSoft publish a Linux build of the first
but not the second - only Windows binaries of both exist in this tree. So the
Linux build does the settings patch, the microcode and the boot entry, and says
plainly that it is leaving the module rebuild out. That part only decides what
happens after a dead coin cell; everything that unlocks the unit is in both.

## Running it

One file, no Python needed:

    dolby-liberator.exe              the window (also what double-clicking does)
    dolby-liberator.exe scan         find units on this subnet
    dolby-liberator.exe ask 192.168.1.220
    dolby-liberator.exe unlock       the whole thing
    dolby-liberator.exe unlock 192.168.1.220 --yes --debug

From source:

    python dolby-liberator.py unlock 192.168.1.220

Several units at once: the window lists what it finds, select as many as you
like, press Unlock. Each gets its own worker, its own state and its own log.

## The commands

| | |
|---|---|
| `scan` | sweep for units. A Dolby hardware address with one of its ports open is a hub |
| `ask` | what the unit says about itself - serial, model, software version, uptime, power user key. No credentials |
| `info` | the same from the outside: certificate, ports, hardware address |
| `unlock` | the one button: back up, patch, write, verify, boot order, reboot |
| `stockcheck` | report what state a unit is in, writing nothing |
| `restore` | erase and write the BIOS region back to a reference image |
| `reboot` | restart a unit; also the cure for a sulking shell |
| `bootorder` | show which device boots first, make a USB stick first, or put it back |
| `sh` | run a command as root on the hub |
| `microcode` | show what microcode the BIOS carries, or bring it up to date on its own |
| `where` | the folders it uses |

Useful flags on `unlock`: `--no-write` stops after working out the patch,
`--no-boot-order` leaves the boot order alone, `--no-microcode` leaves the CPU
microcode alone, `--mode nvram` does only the settings patch, `--no-reboot`
leaves it running, `--password X` for a unit whose CLI password was changed,
`--debug` for the detailed log.

Only one copy can work on a given unit at a time; a second is turned away rather
than allowed to read the flash while the first one writes it. Different units in
parallel are fine, which is what the window does.

## The unit will simply tell you what it is

A Voice Hub publishes its whole object model on tcp/12345 and asks for no
credentials at all. `ask` uses it, and so does everything else: it is where the
serial comes from (so the TLS certificate is optional), and it is how the tool
restarts a unit without needing a shell session or an agent.

That also means **a unit whose CLI password was changed by whoever owned it
before is not a dead end.** If none of the passwords the tool knows are accepted,
it sets the password itself over that channel and carries on. It says so when it
does, because the change cannot be undone - the hub keeps the password encrypted
with its own device key, so the one it had before cannot be read back.

If you would rather it did not, give the right password with `--password`.

## Where things go

**Beside the program**, wherever it was run from - because the one thing anybody
has to be able to find afterwards is their own unit's untouched flash, and next
to the thing they double-clicked is where people look:

    dolby-liberator-backups/K0002213-original.bin    the unit's own flash, never overwritten
    dolby-liberator-20261205-091731.log              the debug log, if it was asked for

If that folder cannot be written to - a read-only share, Program Files - the
backup goes to the per-user folder instead and the run says so rather than
refusing to start.

Working copies stay out of the way, in `%LOCALAPPDATA%\dolby-liberator\` on
Windows and `~/.local/share/dolby-liberator/` on Linux, under `hubs/<address>/`.
A run that works deletes its own working copies afterwards; a run that fails
keeps them, because that is when they are worth having. `where` prints all of it.

The backup is the first read ever taken of a unit and nothing overwrites it. It
is also what `restore` writes back, so there is always a way home.

## The detailed log contains secrets

On purpose: it is complete, so it holds the unit's CLI password and its derived
power user key. That is what makes it useful to send to somebody when a run goes
wrong - and it is why the log header says so, and why "Save log..." asks before
it writes a copy. Read it before passing it on.

## What it changes, and what it does not

In the unit's NVRAM, all of it bit-clearing only so no erase is needed:

- the setup password, cleared;
- `Attempt Secure Boot`, off, and the Platform Key invalidated, which is what
  actually turns Secure Boot off rather than just hiding it;
- `Factory Key Provision`, cleared, so Secure Boot stays off after a CMOS reset;
- `BIOS Lock` (Setup offset 0x8E2), off, in the live records and the defaults.

Then one UEFI boot entry is added, pointing at `\EFI\BOOT\BOOTX64.EFI` with no
hardware path in front of it, so it matches any USB stick carrying a standard
fallback loader, and **`BootNext`** is set to it - the firmware's own one-shot
override. The next boot tries the stick and falls back to the eMMC if there is
none.

It is one-shot on purpose, and also by necessity. This firmware **rebuilds the
boot order on every boot and puts our entry last**: written `200000010002`, read
back `000100022000` after a single reboot. So a permanent "USB first" is not
achievable this way, while `BootNext` demonstrably is - the firmware consumed it
on the next boot, which is how you can tell it was honoured. For booting an
installer once that is the better behaviour anyway: nothing is left pointing at
removable media afterwards. The original boot order is kept so it can be put
back, and `bootorder put-back` does that.

It also rebuilds two modules in the DXE volume, so the setup password cannot
come back after the coin cell dies and the Secure Boot page stays visible. That
is a different class of operation: the volume is compressed, so a few bytes
changed inside a module re-emit about 2.17 MB, and unlike everything else it
needs an **erase**. It refuses unless the board reports Boot Guard off, and it
reads every written byte back **before any reboot**. `--mode nvram` leaves it
out; running it twice is harmless, because an image that already has the rebuilt
modules is recognised and nothing is erased.

### The CPU microcode

The shipped BIOS carries revision **0xC2, dated 2017-11-16**, for this i3-6100U.
Intel's current one is **0xF0, 2021-11-12**, and between them sit the full
Spectre v2 mitigation, L1TF, MDS, TAA, SRBDS and a long list of errata. So the
one button brings it up to date, from the copy Debian ships in
`intel-microcode`, pinned by hash in this build.

It is written in two steps, because the halves fail differently:

1. the new blob goes into **erased** space in the microcode volume, which needs
   no erase at all. Nothing points at it yet, so if that write is wrong or
   interrupted the unit is exactly as it was;
2. only once it has been read back does the firmware's startup table (the FIT)
   get repointed at it - **two bytes** on the chip, in one 4 KB block that does
   have to be erased. If that does not verify it is written again on the spot,
   and if it still will not take the run stops and says so rather than letting
   anything restart the unit.

If the table ever ends up pointing at something that is not a valid update, the
processor loads the microcode in its own ROM and the board starts anyway. That
is why the table is repointed rather than the old blob overwritten in place: the
failure is "no update", not "no boot".

Linux loads microcode itself at every boot from `intel-microcode`, which is
always newer than anything in a BIOS, so for a box that is going to run Debian
this mostly matters for what runs *before* the OS. `--no-microcode` skips it.

Checked on the hardware rather than assumed: after the write and a restart, a
hub running its own Yocto image - which has no microcode package of its own, so
nothing else could have loaded it - reports

    microcode  : 0xf0

On the hub's own software it leaves one thing changed: **developer mode stays
on**. Turning it back off would cost another CLI session - the hub's scarcest
resource - at the end of every run, on a unit somebody has just deliberately
unlocked. The payload is removed and the remote debugging port is closed, which
are the parts that matter, and both are checked before the run calls itself
done. `ask` shows `devtools True` afterwards; that is why.

It does not touch the ME region, the flash descriptor, the GbE region or the
eMMC. It does not install an operating system.

The ME firmware (11.8.50.3460) is deliberately left alone: updating it needs an
Intel-signed image for this OEM SKU, which is not public, and a wrong one leaves
the ME in recovery - which *can* stop the board booting, unlike anything else
here. The Intel RST option ROM is out of date too and is left alone because
nothing on this board uses it.

The TPM is left alone, and that is checked rather than assumed: the patcher
refuses to write if any changed byte falls inside `TPMPERBIOSFLAGS`,
`AMITCGPPIVAR`, `TpmServFlags` or `TcgInternalSyncFlag`. The eMMC's encryption
key lives in the TPM's own NV and is not sealed to any measurement, so none of
this can lock the unit out of its own disk.

## If it goes wrong

**"the hub never even connected to this computer"** - the unit has to be able to
open a connection *back* to the machine running this, on tcp/8399. On Windows,
allow the program through Defender Firewall on private networks. Nothing has
been changed on the unit when this happens.

**The shell being awkward** - this is the flakiest thing about these units and
the tool now treats it as a chore rather than a failure. epsh offers only a few
shell sessions, **every attempt takes one of its own**, and each is held for
about three minutes after use; a session that dies while the GUI restarts can
hold one indefinitely. So the tool gives it two quick tries and then **restarts
the unit over its control channel**, which clears every slot in under a minute,
and starts again - up to three times. Nothing has been written to the flash at
that stage, so there is nothing half-done.

**"N of M byte changes did not take"** - nothing is corrupted. A write cycle the
chipset blocks changes no bytes at all, and every byte that did take stays.
Running the same command again carries on from where it stopped.

**A flash read that fails with a transaction error** - the read shares the bus
with the unit's management engine, which writes its own area when it pleases. The
tool retries; a read changes nothing.

**Still stuck** - `dolby-liberator reboot <address>` restarts the unit with no
credentials and no shell. Failing that, hold R at power-on with a USB keyboard,
which factory resets it and puts the CLI password back to `1739`.

## Building

Windows:  `build\build-windows.ps1`     Linux: `build/build-linux.sh`

Both produce one file with PyInstaller. Builds go in `C:\work\` or `/tmp`, never
in the user profile. A one-file Windows build unpacks itself at each start into
the program's own data folder rather than the user's Temp.

## Tests

    python -I tests/test_biosfix.py      the patcher, offline
    python -I tests/test_protocol.py     wire formats and parsing, offline
    python -I tests/test_dapi.py         the control channel's client, offline
    python -I tests/test_cli_logic.py    the shell driver's awkward cases, offline
    python -I tests/test_job_logic.py    the decisions a run makes, offline
    python -I tests/test_concurrency.py  several units at once, offline
    python -I tests/test_hubscripts.py   the staged scripts parse on Python 3.5
    python -I tests/cycle.py HOST REFERENCE.bin 3    on real hardware

The offline ones need no hardware and no network. `test_biosfix` checks the
counts scale with the number of live NVRAM stores, that every change clears bits,
that the image changes only where the patch says, that running it twice is a
no-op, that an unrecognised image is refused, and that full mode reproduces a
known-good image's DXE volume byte for byte.

`test_dapi` stands up a deliberately awkward loopback server - it splits a
127 KB reply across continuation frames and pings in the middle of it - because
the control channel's WebSocket client is written out in the module rather than
taken from a library, and none of that shows up until it is wrong.

`cycle.py` is the one that matters: it restores a unit to a reference image,
unlocks it, checks it really is fixed, and does the whole thing again as many
times as asked. Set `LIBERATOR_EXE` to drive the built one-file binary instead
of the source - which is the only way to know the thing people are given works,
since the frozen build finds its staged files a different way.

**Ten faults were found this way**, and the three worst came from the offline
fakes rather than the hardware - including one that returned a **silently wrong
value** instead of failing, and one where every shell session was being opened
twice, quietly doubling the pressure on the scarcest thing the hub has. On this
hardware a fault usually looks like "the hub is being slow", so a fake and a
gate beat a longer timeout. The hardware loop found the rest: which no amount of reading the
code would have shown: an agent killed mid-read by the GUI's watchdog, an
adopted agent that was one of those children, a flash read losing the bus to the
management engine, two units sharing a control port, a stock/fixed verdict
resting on counts that did not mean what they said, a GUI restart that never
came, and a dead transport that did not look like a failed session.
