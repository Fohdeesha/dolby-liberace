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
    so the self-signed certificate there is not an obstacle.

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
import os
import time

from . import blobs, dapi, log

# Writable, and lighttpd serves it to the browser on 127.0.0.1:8080. In a
# sub-directory of our own so nothing of the conference phone's is disturbed.
DIR = "/usr/dolby/data/dcp/splash"
IMAGE = "splash.jpg"
URL = "http://127.0.0.1:8080/splash/index.html"

SETUP_DONE = "Device.SetupCompleted"
APP_URL = "Dvms.HubApp.Url"
OOB_URL = "Dvms.HubApp.OobUrl"

# Where the page sends its raise. 12345 is the control channel; 12347 is the
# launcher's AppLink server, which answers something else entirely.
CHANNEL = "wss://127.0.0.1:12345"
# WAE 72 splits the browser into named views and calls this one WEBAPP; WAE 67
# has a single one called `main`. Sending both costs nothing - a name this
# firmware does not have is a command the launcher ignores.
APPS = ("WEBAPP", "main")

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
  var APPS = APPLIST;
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
      for (var a = 0; a < APPS.length; a++) {
        ws.send(JSON.stringify({type: INVOKE, object: "appManager", method: idx,
                                args: ["_WALE_", "URI://raise?app=" + APPS[a]],
                                id: ++id}));
      }
      say("brought itself to the front after " + tries + " tries");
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
    "APPLIST", "[" + ", ".join('"%s"' % a for a in APPS) + "]")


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


def point(host, st=None):
    """Tell the unit to draw the page, remembering what it drew before.

    What it had is kept so a restore can put it back: a unit returned to
    stock and still showing this tool's picture is the same mistake as one
    that says "unlocked" and is not.
    """
    chan = dapi.Session(host, timeout=25.0)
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
                was[name] = now
            st.set(splash_was=was)
        for name, value in ((SETUP_DONE, True), (APP_URL, URL), (OOB_URL, URL)):
            chan.set_value(name, value)
        for method, args in (("setUrl", [URL]), ("setOobUrl", [URL])):
            try:
                chan.call("appManager", method, args)
            except Exception as e:
                log.debug("appManager.%s: %s" % (method, e))
    finally:
        chan.close()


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
                for app in APPS:
                    chan.call("appManager", "sendCmd",
                              ["_WALE_", "URI://raise?app=%s" % app])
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
        for method, args in (("setUrl", [was.get(APP_URL) or STOCK_URL]),
                             ("setOobUrl", [was.get(OOB_URL) or ""])):
            try:
                chan.call("appManager", method, args)
            except Exception as e:
                log.debug("appManager.%s: %s" % (method, e))
    finally:
        chan.close()
    if st is not None:
        st.set(splash_was={}, splash=False)
    if left:
        log.warn("this unit may still be pointing at this tool's page (%s)"
                 % ", ".join(sorted(left)))
        return False
    log.ok("the splash screen is off this unit and its app points where it did")
    return True


def leave(ctl, host, st=None, revive=None):
    """Leave the unit showing the picture. Never raises, never fails a run.

    `revive` is the run's way of getting the unit's control channel back when
    it has gone - the picture goes on through the agent, but pointing the app
    at it is a setting, and a setting needs that channel. On K0005169 the
    channel was refused by the time this ran and the splash screen was the
    third thing in one run to be lost to it.
    """
    why = None
    try:
        if revive is not None:
            try:
                revive(ctl)
            except Exception as e:
                log.debug("could not mend the control channel: %s" % e)
        why = put(ctl)
        if why is None:
            point(host, st)
    except Exception as e:
        why = "%s: %s" % (e.__class__.__name__, e)
    if why is not None:
        log.warn("no splash screen on this unit: %s" % why)
        log.info("it is unlocked all the same, and comes up to Dolby's own "
                 "screen instead")
        return False
    log.ok("this unit shows the splash screen instead of Dolby's setup page, "
           "on this boot and every one after it")
    return True
