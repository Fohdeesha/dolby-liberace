# Dolby Liberator

Unlocks a Dolby Voice Hub over the network so you can run whatever you like on
it. No longer required to open it up and chip clip flash the bios. Just plug in the network port to the same local network as the desktop you run this tool from, and apply power, that's it. No keyboard/monitor/etc needed

## Run it

**Just double-click it and press Unlock.** The only option is whether to write a
debug log.

Also works from a terminal if you have no desktop:

    dolby-liberator.exe --yes                        find a unit and unlock it
    dolby-liberator.exe --yes --debug                same, plus a log worth sending
    dolby-liberator.exe unlock 192.168.1.220 --yes   name it yourself if you don't want a scan

On Linux, `chmod +x dolby-liberator-*-linux-x86_64` and then the same
commands. No root needed  

Process should take a little less than 10 minutes. Next to the exe/binary you ran, you'll get a backup of your stock bios and a log of the run

**!!! Inbound tcp/8399 on your machine must be open** - the dolby box calls back on it. If you have windows firewall enabled or any fw on linux:

    Windows, admin  New-NetFirewallRule -DisplayName dolby-liberator -Direction Inbound -Protocol TCP -LocalPort 8399 -Action Allow
    Linux           sudo ufw allow 8399/tcp
                    sudo firewall-cmd --add-port=8399/tcp
                    sudo iptables -I INPUT -p tcp --dport 8399 -j ACCEPT


## What it does

- clears the BIOS password
- Secure Boot off, BIOS Lock off
- rebuilds two BIOS modules so neither comes back if the CMOS battery dies
- Updates CPU microcode 0xC2 (2017) to 0xF0 (2021)
- Sets a one-shot USB-first boot preference, so the next boot is your desired USB drive (OS installer etc)

It saves the unit's own 16 MB BIOS beside the program before writing anything
and reads every byte back off the chip afterwards. It never touches the ME, the
flash descriptor, the GbE region, the eMMC or the TPM

## Where things land

Beside the program:

    dolby-liberator-backups/K0002213-original.bin   the unit's own flash, never overwritten
    dolby-liberator-20261206-0917.log               only if you asked for one

That backup is the first read ever taken off the unit and it's what `restore`
writes back

## If it fails

run it with the debug flag, and then again with the diagnose flag, then open an issue and attach the resulting debug log and diagnose log files:
```
dolby-liberator.exe --yes --debug
dolby-liberator.exe diagnose
```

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
| `where` | the folders it uses |

Leave the address off any of them and it sweeps the subnet

Add `--syslog` to `unlock` or `diagnose` and the unit streams its own log into
the file for the length of the run - the fastest way to see what it thinks is
wrong. That needs inbound UDP 5514 too, and the logging settings go back
afterwards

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
