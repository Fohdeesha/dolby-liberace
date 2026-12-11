"""Leave the unit showing something of its own instead of Dolby's setup screen.

An unlocked hub still comes up to "Connect your conference phone to the hub
using an ethernet cable", which is wrong and is a poor way to find out whether
the unlock worked. This puts a picture there instead, on that boot and every
one after it.

Nothing is patched, nothing is executed, and the switch file is not touched.
The rootfs is a read-only squashfs and is never written to. Three of the hub's
own mechanisms do all of it, and all three were measured on K0008009 with its
HDMI output looped back into its own capture card, so the screen could be read
rather than taken on trust:

  * **Where the page lives.** `/usr/dolby/data/dcp` is writable and lighttpd
    serves it on `127.0.0.1:8080`, so the hub serves the page to itself. It has
    to be served rather than opened as a `file://` URL, because a page from
    `file://` is not allowed to open the websocket below.
  * **What gets drawn.** Setting `Dvms.HubApp.Url` is followed, in the unit's
    own log, by `UI - Sending URI://loadUrl ... to _WALE_` and `WALE - Loading
    url:`. `Device.SetupCompleted` matters as much: a unit whose out-of-box
    setup was never finished runs no app at all.
  * **Being seen.** The launcher creates the browser's view *behind* its own Qt
    screen - `Created app WEBAPP with parameters >1920x1080+0+0:show:lower<` -
    so the page renders full size and nobody ever sees it. One command fixes
    that, `URI://raise?app=WEBAPP`, and the page sends it itself: it opens the
    hub's own control channel at `wss://127.0.0.1:12345` and calls
    `appManager.sendCmd`. The browser runs with `--allow-insecure-localhost`,
    so the self-signed certificate there is not an obstacle. WAE 67 does the
    same with other names and another call - `Show window mainApp` then
    `Lower window mainApp` in its log - which `RAISES` below spells out.

The page raising itself is what lets this survive a reboot while leaving
nothing behind. Every earlier attempt needed something to run at boot, and the
only thing on this unit that runs at boot is the switch file the unlock payload
uses - so a splash screen would have meant leaving every unit with a file that
runs commands as root, for a wallpaper. It does not.

The page sizes the picture to fit rather than to fill: it grows until one side
meets the edge and stops, so nothing is cropped and the rest stays black. That
is `max-width`/`max-height` on the image rather than `object-fit`, so the
element's own box is the drawn picture and the size can be read back out of the
unit's log. Checked at 1920x1080, 1920x1200, 1600x1200, 1280x1024 and 1280x960.

**Nothing here may fail an unlock.** It runs after the flash work is finished
and verified, every step is guarded, and the worst case is a unit that is
unlocked and still shows Dolby's screen.
"""
import json
import os
import re
import time

from . import blobs, dapi, log

# Writable, and lighttpd serves it to the browser on 127.0.0.1:8080. In a
# sub-directory of our own so nothing of the conference phone's is disturbed.
DIR = "/usr/dolby/data/dcp/splash"
IMAGE = "splash.jpg"
URL = "http://127.0.0.1:8080/splash/index.html"
# The same page opened directly, for a firmware whose own web server does not
# serve that folder. A `file://` page cannot open the websocket below, so it
# cannot bring itself to the front - but on a unit whose launcher draws the app
# full screen anyway, being drawn is the whole of it.
FILE_URL = "file://" + DIR + "/index.html"
# A string that is in our page and in nothing else, so fetching the URL from
# the unit itself says whether the unit can really serve it.
MARKER = "DVH-SPLASH"

SETUP_DONE = "Device.SetupCompleted"
APP_URL = "Dvms.HubApp.Url"
OOB_URL = "Dvms.HubApp.OobUrl"

# Where the page sends its raise. 12345 is the control channel; 12347 is the
# launcher's AppLink server, which answers something else entirely.
CHANNEL = "wss://127.0.0.1:12345"
# What brings the page forward, as each firmware takes it. They differ in more
# than the view's name: WAE 72's `sendCmd` takes the process and then the
# command, WAE 67's takes the command alone. Sent the WAE 72 way, WAE 67 drops
# the second argument and passes `_WALE_` on as the command - `Format error in
# _WALE_`, fourteen times in one run on K0005169, whose page loaded every time
# and was never once in front. Both go out, because each firmware discards the
# other's: WAE 72 refuses a call that brings too few arguments and sends
# nothing (measured on K0008009), and WAE 67 does the above.
RAISES = (("_WALE_", "URI://raise?app=WEBAPP"), ("URI://raise?app=main",))
# What the browser logs when it has done it, on WAE 72 and on WAE 67.
RAISED = re.compile(r"Raise window (WEBAPP|mainApp)")

# The hub tries a page that failed to load again after this long, in its own
# words: `Retrying to load app in 15 seconds`.
HUB_RETRY = 15.0

PAGE = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>unlocked</title>
<style>
  html, body {
    margin: 0;
    padding: 0;
    width: 100%;
    height: 100%;
    background: #000;
    overflow: hidden;
  }
  body {
    display: flex;
    align-items: center;
    justify-content: center;
  }
  img {
    display: block;
    max-width: 100%;
    max-height: 100%;
    width: auto;
    height: auto;
  }
</style>
</head>
<body>
<img id="s" src="IMAGE" alt="">
<script>
(function () {
  var INIT = 3, INVOKE = 6, RESPONSE = 10;
  var CHANNEL = "CHANNELURL";
  var RAISES = RAISELIST;
  var tries = 0, timer = null;

  function say(what) {
    // The browser sends console output to the unit's syslog, which is the only
    // account this page can give of itself. `unlock --syslog` collects it.
    try { console.log("DVH-SPLASH " + what); } catch (e) {}
  }

  function raise() {
    tries++;
    var ws;
    try { ws = new WebSocket(CHANNEL); } catch (e) { return; }
    var id = 0;
    ws.onopen = function () { ws.send(JSON.stringify({type: INIT, id: ++id})); };
    ws.onerror = function () {};
    ws.onmessage = function (ev) {
      var m;
      try { m = JSON.parse(ev.data); } catch (e) { return; }
      if (m.type !== RESPONSE || !m.data || !m.data.appManager) { return; }
      var ms = m.data.appManager.methods || [], idx = null;
      for (var i = 0; i < ms.length; i++) {
        if (ms[i][0] === "sendCmd") { idx = ms[i][1]; break; }
      }
      if (idx === null) { ws.close(); return; }
      for (var a = 0; a < RAISES.length; a++) {
        ws.send(JSON.stringify({type: INVOKE, object: "appManager", method: idx,
                                args: RAISES[a], id: ++id}));
      }
      say("asked to be brought to the front after " + tries + " tries");
      if (timer) { clearInterval(timer); timer = null; }
      setTimeout(function () { ws.close(); }, 1000);
    };
  }

  // core_services, which serves that channel, comes up long after the browser
  // does - over 300 seconds on one boot - so this keeps asking rather than
  // assuming a time.
  timer = setInterval(function () {
    if (tries > 240) { clearInterval(timer); timer = null; say("gave up asking to be raised"); }
    else { raise(); }
  }, 5000);
  raise();

  var img = document.getElementById("s");
  function report() {
    var r = img.getBoundingClientRect();
    var w = window.innerWidth, h = window.innerHeight;
    var fit = img.naturalWidth && img.naturalHeight
      ? Math.min(w / img.naturalWidth, h / img.naturalHeight) : 0;
    say("viewport=" + w + "x" + h
        + " image=" + img.naturalWidth + "x" + img.naturalHeight
        + " drawn=" + Math.round(r.width) + "x" + Math.round(r.height)
        + " want=" + Math.round(img.naturalWidth * fit)
        + "x" + Math.round(img.naturalHeight * fit));
  }
  img.addEventListener("load", report);
  img.addEventListener("error", function () { say("image failed to load"); });
  if (img.complete && img.naturalWidth) { report(); }
  window.addEventListener("resize", function () { setTimeout(report, 50); });
})();
</script>
</body>
</html>
""".replace("IMAGE", IMAGE).replace("CHANNELURL", CHANNEL).replace(
    "RAISELIST", json.dumps([list(r) for r in RAISES]))


def page_bytes():
    return PAGE.encode("utf-8")


def image_bytes():
    """The picture, or None if this build was made without it.

    Deliberately not `blobs.read`, which ends the process when a file is
    missing. That is right for the microcode; it is not right for a decoration
    that runs after the unlock is finished and verified.
    """
    path = blobs.path(IMAGE)
    if not os.path.exists(path):
        log.debug("no %s in this build, so there is no splash screen to leave"
                  % IMAGE)
        return None
    with open(path, "rb") as f:
        return f.read()


def served(ctl, url=URL):
    """Can the unit itself fetch the page? (True/False, what it said).

    The one thing nobody checked. `put` copied the files, `point` set the
    settings, and the run said "this unit shows the splash screen ... on this
    boot and every one after it" on the strength of two byte counts. Asking
    the unit to fetch its own URL settles whether it can in one command.

    Both firmware generations serve it. K0005169's `ERR_ABORTED` and
    `FAIL_INTERNAL` were first read as WAE 67 serving nothing there, and its
    own log has `URL LoadEnd - Success: 200` for this page on every start of
    its browser: what failed was `point`, loading it twice at once.
    """
    cmd = (" || ".join("%s %s 2>/dev/null" % (w, url) for w in (
        "busybox wget -T4 -qO-", "/bin/busybox wget -T4 -qO-",
        "wget -T4 -qO-", "/usr/bin/wget -T4 -qO-", "curl -sk")))
    try:
        out = ctl.sh(cmd, timeout=90, check=False) or ""
    except Exception as e:
        return None, "%s: %s" % (e.__class__.__name__, e)
    if MARKER in out:
        return True, "%d bytes" % len(out)
    return False, (out.strip()[:120] or "nothing came back")


def drawing(host, timeout=25.0):
    """What the hub says its app is doing, or None.

    `SUCCESS` once the page has loaded; `FAIL_INTERNAL` is what the launcher
    reports when it has given up on a URL that will not load, which is what
    K0005169 logged twice after this tool told its operator the splash screen
    was installed.
    """
    try:
        with dapi.Dapi(host, timeout=timeout) as d:
            return d.value("Device.App.Status")
    except Exception as e:
        log.debug("could not read the app status: %s" % e)
        return None


def put(ctl):
    """Put the picture and its page where the hub will serve them.

    Returns None when both are there, or a sentence saying what stopped it -
    never a bare False. A step that can quietly do nothing is worse than one
    that fails, because nobody goes looking for it.
    """
    image = image_bytes()
    if image is None:
        return "this build has no %s in it" % IMAGE
    ctl.sh("mkdir -p %s" % DIR, check=False)
    for name, body in (("index.html", page_bytes()), (IMAGE, image)):
        with open(os.path.join(ctl.servedir, name), "wb") as f:
            f.write(body)
        res = ctl.call("fetch", timeout=300, url="/f/" + name,
                       path="%s/%s" % (DIR, name), mode=0o644)
        if not res.get("ok"):
            return "the unit would not take %s: %s" % (name, res.get("error"))
        if res.get("bytes") != len(body):
            return ("%s arrived as %s bytes instead of %d"
                    % (name, res.get("bytes"), len(body)))
    return None


# What Dolby's own firmware points its app at, for a unit going back to
# stock with no record of what it had. Read off both firmware generations.
STOCK_URL = "http://app.console.dolbyvoice.com/index.html"


def ours(value):
    """Is this app URL one this tool left behind rather than the unit's own?"""
    text = str(value or "")
    return bool(text) and (text == URL or "/splash/" in text or "/oob" in text)


def raised(lines):
    """Did the unit's browser say it brought the page forward?

    True or False out of the unit's own log, None when there is none to ask.
    Sending the command proves nothing: the page on K0005169 sent it fourteen
    times, reported success fourteen times, and was refused every time.
    """
    if lines is None:
        return None
    return any(RAISED.search(str(line)) for line in lines)


def _done(value):
    return value in (True, "true", "True", 1, "1")


def setup_pending(host):
    """True when the unit says its out-of-box setup was never finished."""
    try:
        with dapi.Dapi(host, timeout=15.0) as d:
            value = d.value(SETUP_DONE)
    except Exception as e:
        log.debug("could not read %s: %s" % (SETUP_DONE, e))
        return False
    return value is not None and not _done(value)


def finish_setup(host, st=None):
    """Mark the out-of-box setup done, ahead of a restart the run makes anyway.

    A unit that booted with its setup unfinished restarts itself about three
    seconds after this is set ("Rebooting the device in 3 seconds by internal
    request", measured on K0008004), and app settings written in those seconds
    are gone when it comes back. So it is set only where the run is about to
    restart the unit itself.
    """
    if st is not None:
        was = dict(st.get("splash_was") or {})
        was.setdefault(SETUP_DONE, False)
        st.set(splash_was=was)
    chan = dapi.Session(host, timeout=25.0)
    try:
        return chan.set_and_confirm(SETUP_DONE, True)
    except Exception as e:
        log.debug("could not set %s: %s" % (SETUP_DONE, e))
        return False
    finally:
        chan.close()


def point(host, st=None, url=URL):
    """Tell the unit to draw the page, remembering what it drew before.

    What it had is kept so a restore can put it back: a unit returned to
    stock and still showing this tool's picture is the same mistake as one
    that says "unlocked" and is not.

    True when the unit's setup had to be marked done here, which makes it
    restart itself a few seconds later.
    """
    chan = dapi.Session(host, timeout=25.0)
    flipped = False
    try:
        if st is not None:
            was = dict(st.get("splash_was") or {})
            for name in (SETUP_DONE, APP_URL, OOB_URL):
                if name in was:
                    continue
                try:
                    now = chan.value(name)
                except Exception:
                    continue
                if name != SETUP_DONE and ours(now):
                    continue
                if name == SETUP_DONE and _done(now):
                    # Only if the unit really had it on. Recording this run's
                    # own `SetupCompleted = True` as the unit's left a
                    # never-set-up unit "set up" after a restore, pointed at
                    # Dolby's dead URL.
                    was[name] = now
                    continue
                if name == SETUP_DONE:
                    was[name] = False
                    continue
                was[name] = now
            st.set(splash_was=was)
        try:
            pending = not _done(chan.value(SETUP_DONE))
        except Exception:
            pending = False
        # The URLs first: marking setup done restarts a unit that booted
        # without it, and URLs written after that are lost (K0008004).
        for name, value in ((APP_URL, url), (OOB_URL, url), (SETUP_DONE, True)):
            if not chan.set_and_confirm(name, value):
                log.warn("this unit would not take %s = %r, so the picture is "
                         "not what it will draw" % (name, value))
            elif name == SETUP_DONE:
                flipped = pending
        # Nothing more is asked for, and `appManager.setUrl` least of all. It
        # takes no URL on either firmware (`1 arguments given, but method only
        # takes 0`): it loads the app again from the setting, and the write
        # above has already loaded it, even when the value did not change.
        # WAE 67 cannot take two loads at once. Each one's failure page aborts
        # the other's - 594 times in four seconds on K0005169 - and a page
        # that was loaded and reporting SUCCESS was left at FAIL_INTERNAL by
        # the run that put it there.
    finally:
        chan.close()
    return flipped


def bring_forward(host, tries=6, gap=5.0):
    """Raise the page from here, for the run that installs it.

    Only ever a convenience: the page does this for itself from the unit, which
    is what makes it survive a reboot. It has to reach a browser that has
    settled - sent straight after a restart it reaches the instance that is on
    its way out, and the log then says it worked while the screen does not
    change.
    """
    for n in range(tries):
        try:
            chan = dapi.Session(host, timeout=20.0)
            try:
                for args in RAISES:
                    chan.call("appManager", "sendCmd", list(args))
                return True
            finally:
                chan.close()
        except Exception as e:
            log.debug("bringing the splash forward (%d of %d): %s"
                      % (n + 1, tries, e))
            if n + 1 < tries:
                time.sleep(gap)
    return False


def take_away(ctl, host, st=None):
    """Remove the picture and point the app back. Never raises.

    Part of a restore rather than a tidy-up: the one thing worse than a unit
    that still shows Dolby's screen is one that is back to stock and shows
    this tool's picture instead.
    """
    try:
        ctl.sh("rm -rf %s" % DIR, timeout=60, check=False)
    except Exception as e:
        log.debug("could not remove %s: %s" % (DIR, e))
    was = dict((st.get("splash_was") or {})) if st is not None else {}
    try:
        chan = dapi.Session(host, timeout=20.0)
    except Exception as e:
        log.debug("no control channel to put the app back with: %s" % e)
        return False
    left = {}
    try:
        for name in (APP_URL, OOB_URL, SETUP_DONE):
            if name in was:
                value = was[name]
            elif name == SETUP_DONE:
                continue
            else:
                value = STOCK_URL if name == APP_URL else ""
            try:
                chan.set_value(name, "" if value is None else value)
            except Exception as e:
                left[name] = value
                log.debug("%s stayed as this tool set it: %s" % (name, e))
    finally:
        chan.close()
    if st is not None:
        # Only once the writes are known to have gone. Forgetting them first
        # meant a restore that could not reach the channel lost what the unit
        # had for good.
        st.set(splash=False)
        if not left:
            st.set(splash_was={})
    if left:
        log.warn("this unit may still be pointing at this tool's page (%s)"
                 % ", ".join(sorted(left)))
        return False
    log.ok("the splash screen is off this unit and its app points where it did")
    return True


def leave(ctl, host, st=None, revive=None, hub_lines=None):
    """Leave the unit showing the picture. Never raises, never fails a run.

    `revive` is the run's way of getting the unit's control channel back when
    it has gone - the picture goes on through the agent, but pointing the app
    at it is a setting, and a setting needs that channel. On K0005169 the
    channel was refused by the time this ran and the splash screen was the
    third thing in one run to be lost to it.

    Nothing here is claimed any more without evidence. The unit is asked to
    fetch its own page before the app is pointed at it, and asked what its app
    is doing afterwards. `hub_lines` is the unit's own log when the run is
    collecting it, and then the browser is asked for its word as well: a page
    that has loaded is not a page anybody can see.
    """
    why = None
    try:
        if revive is not None:
            try:
                revive(ctl)
            except Exception as e:
                log.debug("could not mend the control channel: %s" % e)
        why = put(ctl)
    except Exception as e:
        why = "%s: %s" % (e.__class__.__name__, e)
    if why is not None:
        log.warn("no splash screen on this unit: %s" % why)
        log.info("it is unlocked all the same, and comes up to Dolby's own "
                 "screen instead")
        return False

    url = URL
    ok, said = served(ctl)
    if ok is False:
        log.warn("this unit's own web server does not serve %s (%s), so the "
                 "page cannot load from there" % (URL, said))
        log.info("pointing its app straight at the file instead; the picture "
                 "shows, but it cannot bring itself to the front the way the "
                 "served page does")
        url = FILE_URL
    elif ok is None:
        log.debug("could not ask the unit to fetch its own page (%s)" % said)

    before = len(hub_lines()) if hub_lines is not None else 0
    try:
        flipped = point(host, st, url=url)
    except Exception as e:
        log.warn("no splash screen on this unit: %s: %s"
                 % (e.__class__.__name__, e))
        return False
    if flipped:
        log.ok("the splash screen's picture, page and settings are on this "
               "unit (%s)" % url)
        log.warn("its out-of-box setup was only marked done just now, and the "
                 "hub restarts itself a few seconds after that; the splash "
                 "screen comes up when it is back")
        return True

    # And what the unit makes of it. SUCCESS once the page has loaded;
    # FAIL_INTERNAL is a load that failed, which the hub tries again by
    # itself, so it is only the answer once those tries have had their turn.
    status = None
    waited = 2 * HUB_RETRY + 5
    end = time.time() + waited
    while time.time() < end:
        time.sleep(2.5)
        status = drawing(host)
        if status == "SUCCESS":
            break
    if status == "SUCCESS":
        said = hub_lines()[before:] if hub_lines is not None else None
        seen = raised(said) if said else None
        if seen is False:
            # The page asks for itself the moment it loads. Asked from here
            # as well before anything is said about what is on the screen.
            bring_forward(host, tries=2)
            time.sleep(3.0)
            seen = raised(hub_lines()[before:])
        if seen is False:
            log.warn("this unit loaded the splash page (its app reports "
                     "SUCCESS on %s) and its browser never said it brought it "
                     "forward, so the page is most likely still behind "
                     "Dolby's own screen" % url)
            return True
        log.ok("this unit shows the splash screen instead of Dolby's setup "
               "page, on this boot and every one after it (its app reports "
               "SUCCESS on %s%s)"
               % (url, ", and its browser logged bringing it forward"
                  if seen else ""))
        return True
    if status == "FAIL_INTERNAL":
        log.warn("the picture and the settings are on this unit and its app "
                 "will not load the page: it still reports FAIL_INTERNAL for "
                 "%s after %d seconds of its own retries. "
                 "The screen stays as it was." % (url, waited))
        return False
    log.ok("the splash screen's picture, page and settings are on this unit "
           "(%s)" % url)
    log.info("its app reports %r rather than SUCCESS, so whether the screen "
             "really changed is not something this run can see"
             % (status or "nothing"))
    return True
