# Dolby Liberace

Chains together several new & novel exp*oits to completely unlock a Dolby Voice Hub remotely over the network so you can run whatever you like on
it. No more disassembly and BIOS SPI flashing required. These were [once popular on ServeTheHome forums](https://forums.servethehome.com/index.php?threads/20-mini-pc-dolby-controller-with-unknown-firmware-password.45679/) as they were $9 on ebay and made an interesting super low power lab box, with HDMI capture capabilities

![Dolby Voice Hub](docs/dolby-voice-hub.png)

- **CPU** Intel Core i3-6100U, 2C/4T Skylake-U with HD Graphics 520
- **RAM** one DDR4 SO-DIMM, 4 GB stock, single channel - up to 16GB works
- **Network** dual gigabit Intel NICs, an I219-LM and an I211
- **Wi-Fi** Intel Dual Band Wireless-AC 3168, 1x1 ac + Bluetooth, on M.2 E-key
- **Storage** 8 GB SanDisk eMMC on the board
- **Free slots** one M.2 2242, NVMe works. The E-key and the mini-PCIe are taken by the Wi-Fi and the capture card
- **Video out** 2x HDMI, 4K30 max
- **Video in** 1x HDMI, 1080p30 max - AverMedia C353 capture card
- **Ports** three USB 3.0 plus a USB OTG port
- **Power** 19V 2A on a standard 5.5x2.5mm locking barrel jack, 10w idle
- **Also on board** Infineon SLB9665 TPM 2.0, IT8528 EC, 16 MB SPI flash

## Using the unlocker
A couple simple prereqs:
 - the Dolby box needs its network port (furthest right NIC in pic above) plugged into the same local network as the machine you run this tool from
 - the machine you run this from has inbound port 8399 (tcp) open. That might mean opening it in windows firewall, or ufw/iptables/etc in *nix
 - If the tool fails, the hub probably needs factory reset first. Just spam the r key on a keyboard while it powers up, should land in a "factory reset" menu
 - **Unplug any bootable USB stick from the hub until it's done.** There's a reboot in the middle, and that's the first boot with Secure Boot off - so a stick the hub used to refuse will boot on it. The tool pins that reboot back to DolbyOS, but a stick that isn't there can't win. The last thing it does is point the *next* boot at your stick on purpose

**Then just double click the tool's exe or \*nix binary on a desktop environment, and hit unlock in the GUI!** Works from the CLI as well if you have no desktop environment:
```
dolby-liberace.exe --yes                        find a unit and unlock it
dolby-liberace.exe --yes 192.168.1.220          skip the scan, you know where it is
```

On Linux, `chmod +x dolby-liberace-*-linux-x86_64` and then the same
commands. No root needed  

Process should take a little less than 10 minutes. Next to the exe/binary you ran, you'll get a backup of your stock bios and a log of the run

**!!! Inbound tcp/8399 on your machine must be open** - the dolby box calls back on it. If you have windows firewall enabled or any fw on linux:

    Windows, admin  New-NetFirewallRule -DisplayName dolby-liberace -Direction Inbound -Protocol TCP -LocalPort 8399 -Action Allow
    Linux           sudo ufw allow 8399/tcp
                    sudo firewall-cmd --add-port=8399/tcp
                    sudo iptables -I INPUT -p tcp --dport 8399 -j ACCEPT


## What it does

- clears the BIOS password
- Secure Boot off, BIOS Lock off
- rebuilds two BIOS modules so neither comes back if the CMOS battery dies or BIOS is reset
- Updates CPU microcode 0xC2 (2017) to 0xF0 (2021)
- Sets a one-shot USB-first boot preference, so the next boot is your desired USB drive (OS installer etc)
- Inserts a record into the DolbyOS marking it as unlocked, so a later `scan` says which boxes are done without logging into any of them

It saves the unit's own 16 MB BIOS beside the program before writing anything
and reads every byte back off the chip afterwards to verify the run. It never touches the ME, the
flash descriptor, the GbE region, the eMMC or the TPM

## If it fails

It probably just needs a factory reset first, see the start of this readme. If it still fails, run it with the debug flag, and then again with the diagnose flag, then open an issue and attach the resulting debug log and diagnose log files:
```
dolby-liberace.exe --yes --debug --syslog
dolby-liberace.exe diagnose --syslog
```
`--syslog` makes the hub stream its own log into those files, which is usually the
fastest way to see what it thinks is wrong. It needs inbound UDP 5514 open too,
the same way 8399 is

## The other commands

These should typically never be needed:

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
| `probe` | ask a unit everything in one run: every way into its browser, its own log and files, where it keeps the browser's switch file, what it could download with. For firmware the unlock can't get root on. Writes a report after every round, and nothing to the flash |
| `peek` | read a unit's own files through its browser, with no root and nothing run on it. Says where that unit keeps the browser's switch file |
| `pull` | copy whole files off a unit the same way, binaries included - its `wal-e` is what decides what the switch file does, so a firmware nobody has becomes an offline question |
| `where` | the folders it uses |

Leave the address off and it sweeps the subnet. `bootorder` and `microcode` want a
word first (`bootorder usb-first`, `microcode show`), and `sh` wants the address

## The flags

On `unlock`, which is the one you'll run:

| | |
|---|---|
| `--yes` | don't ask before writing |
| `--debug` | write the detailed log |
| `--syslog` | fold the hub's own log into it. Needs inbound UDP 5514 |
| `--no-write` | do everything up to the write, then stop |
| `--mode nvram` | the shallow fix: unlocks it now, lock comes back on a CMOS clear |
| `--no-microcode` | leave the CPU microcode alone |
| `--no-boot-order` | don't make USB first |
| `--no-reboot` | leave it running afterwards |
| `--password PW` | a CLI password to try, if the unit isn't on the factory one |
| `--serial K000xxxx` | the serial, if its certificate can't be read |
| `--fetch WAY` | make the hub download one particular way (`busybox`, `wget`, `shell`, `curl`, `python`). It tries all of them by itself, so this is only for finding out which ones a unit can do |
| `--flag-path PATH` | where the unit keeps the browser's switch file. It works that out from the web engine the unit reports and from the unit's own launcher script, so this is only for a firmware that will not say |
| `--bring-python` | send the Python it carries even to a unit that has one. A firmware with none gets it anyway |

`--debug` and `--log FILE` work on every command. `scan` takes `--subnet
192.168.1.0/24` and `--all-interfaces`, `restore` takes `--reference IMAGE.bin`,
`diagnose` takes `--out FILE` and `--watch SECONDS`

## Building

    build\build-windows.ps1
    build/build-linux.sh

PyInstaller, one file each, output in `C:\work` or `/tmp`. Both platforms do
exactly the same thing and produce byte-identical firmware, which the tests
check. LongSoft ship no Linux UEFIReplace, so `build/build-uefitool-linux.sh`
builds one from their `old_engine` source - already in the tree, only needed if
you want to check it yourself

## Tests

    for f in tests/test_*.py; do python -I "$f"; done

Eleven suites, no hardware or network. One that needs a unit:

    python -I tests/cycle.py HOST REFERENCE.bin 3

It restores, unlocks, checks it really is unlocked, and repeats. Set
`LIBERACE_EXE` to point it at the built binary instead of the source - the only
way to know the thing people download works

### credits
clanked up by J.Sands / Fohdeesha  
thank u Liberace for ur service
