"""Leave the unit showing something of its own instead of Dolby's setup screen.

An unlocked hub still comes up to "Connect your conference phone to the hub
using an ethernet cable", which is wrong and is a poor way to find out whether
the unlock worked. This puts a picture there instead, on that boot and every
one after it.

Nothing is patched and nothing is replaced. The rootfs is a read-only squashfs
and is never touched; all three parts of this use the hub's own mechanisms, and
all three were measured on K0008009:

  * **The page.** `/usr/dolby/data` is ext4, read-write, with about 880 MB
    free, so the picture lives beside the unit's own state and survives a
    reboot.
  * **What to draw.** Setting `Dvms.HubApp.Url` is followed, in the unit's own
    log, by `UI - Sending URI://loadUrl ... to _WALE_` and `WALE - Loading
    url:`. `Device.SetupCompleted` matters as much: a unit whose out-of-box
    setup was never finished runs no app at all, the state its own log calls
    "No apps to load for OOB".
  * **Being seen.** This is the part that is not obvious. The launcher creates
    the browser's WEBAPP view with `:show:lower` - shown, but stacked behind
    the launcher's own Qt screen. The page renders perfectly and nobody ever
    sees it. The stacking comes from a switch on the browser's command line,
    `--wae_WEBAPP_geometry=WxH+X+Y:...`, and the hub reads extra switches out
    of the same file the unlock payload uses. Writing `:show:raise` there puts
    the page in front at every boot.

The geometry in that switch does not have to be right. The launcher measures
the display itself and sends `URI://resize?app=WEBAPP?width=...?height=...`
straight after creating the view: tested by setting a deliberately wrong
640x480, after which the page reported a 1920x1080 viewport and drew to fit.
So one switch is correct on every display.

The page sizes the picture to fit rather than to fill - it grows until one side
meets the edge and stops, so nothing is ever cropped and the rest stays black.
That uses `max-width`/`max-height` rather than `object-fit`, so the element's
own box is the drawn picture, which keeps an eight-year-old browser engine out
of the decision and lets the result be measured from off the box. Checked at
1920x1080, 1920x1200, 1600x1200, 1280x1024 and 1280x960: the drawn size
equalled the computed fit every time.

**Nothing here may fail an unlock.** It runs after the flash work is finished
and verified, every step is guarded, and the worst case is a unit that is
unlocked and still shows Dolby's screen.
"""
import os
import time

from . import blobs, control, dapi, log

# Beside the unit's own data, deliberately not under `stage.HUB_DIR`, which the
# tidy-up deletes at the end of every run.
DIR = "/usr/dolby/data/splash"
IMAGE = "splash.jpg"
URL = "file://%s/index.html" % DIR

RAISER = "raiser.py"

# What puts the page in front at every boot. The view has to be raised by a
# command sent to a browser that has settled, and nothing on this unit can run
# anything at boot - the rootfs and /etc are a read-only squashfs, and every
# writable file the rootfs reads is data, not code. The one exception is the
# file CEF reads extra switches from, so the raiser is started from there, the
# same way the unlock payload is, and polls until the channel answers.
#
# Shaped like `control.payload` and for the same reasons: `--gpu-launcher` as
# well as `--renderer-cmd-prefix`, because a browser with no page still starts
# a GPU process; and it ends by exec'ing the browser binary with the arguments
# the subprocess was launched with, because handing them to the launcher
# instead starts another browser, and that multiplies.
#
# The lock is one directory, made atomically: one browser start spawns several
# subprocesses and each runs this, but only the first gets the directory. The
# raiser removes it when it is done, so the next browser start can try again.
LOCK = "/tmp/.dvh-splash"


def hook(flag_path=None, browser="/usr/bin/wal-e"):
    flag = flag_path or control.FLAG_PATH
    switches = " ".join(("--renderer-cmd-prefix=/bin/sh", "--gpu-launcher=/bin/sh",
                         "--browser-subprocess-path=%s" % flag))
    script = ("(mkdir %s&&python3 %s/%s>/dev/null 2>&1)&exec %s \"$@\";"
              % (LOCK, DIR, RAISER, browser))
    out = "%s ;%s" % (switches, script)
    if len(out) > control.SWITCH_LIMIT:
        raise ValueError("the splash hook is %d characters and the hub keeps "
                         "about %d, dropping the rest without saying so"
                         % (len(out), control.SWITCH_LIMIT))
    return out


SWITCH = hook()

SETUP_DONE = "Device.SetupCompleted"
APP_URL = "Dvms.HubApp.Url"
OOB_URL = "Dvms.HubApp.OobUrl"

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
  function say(what) {
    // The browser sends console output to the unit's syslog, which is the only
    // account this page can give of itself if it ever comes up wrong on
    // somebody else's unit. `unlock --syslog` collects it.
    try { console.log("DVH-SPLASH " + what); } catch (e) {}
  }
  function report() {
    var i = document.getElementById("s");
    var r = i.getBoundingClientRect();
    var w = window.innerWidth, h = window.innerHeight;
    var fit = i.naturalWidth && i.naturalHeight
      ? Math.min(w / i.naturalWidth, h / i.naturalHeight) : 0;
    say("viewport=" + w + "x" + h
        + " image=" + i.naturalWidth + "x" + i.naturalHeight
        + " drawn=" + Math.round(r.width) + "x" + Math.round(r.height)
        + " at=" + Math.round(r.left) + "," + Math.round(r.top)
        + " want=" + Math.round(i.naturalWidth * fit)
        + "x" + Math.round(i.naturalHeight * fit));
  }
  var img = document.getElementById("s");
  img.addEventListener("load", report);
  img.addEventListener("error", function () { say("image failed to load"); });
  if (img.complete && img.naturalWidth) { report(); }
  window.addEventListener("resize", function () { setTimeout(report, 50); });
})();
</script>
</body>
</html>
""".replace("IMAGE", IMAGE)


def page_bytes():
    return PAGE.encode("utf-8")


def image_bytes():
    """The picture, or None if this build was made without it.

    Deliberately not `blobs.read`, which ends the process when a file is
    missing. That is right for the microcode and for flashrom; it is not right
    for a decoration that runs after the unlock is finished and verified.
    """
    path = blobs.path(IMAGE)
    if not os.path.exists(path):
        log.debug("no %s in this build, so there is no splash screen to leave"
                  % IMAGE)
        return None
    with open(path, "rb") as f:
        return f.read()


def is_ours(text):
    """Is this flag-file content the splash switch and nothing else?

    Used by the tidy-up, which removes that file on every run. Without this it
    would take the splash screen off the next unit anybody ran any command
    against.
    """
    return bool(text) and text.strip() == SWITCH


def put(ctl):
    """Put the picture and its page on the unit. True if both are there."""
    image = image_bytes()
    if image is None:
        return False
    ctl.sh("mkdir -p %s" % DIR, check=False)
    files = [("index.html", page_bytes()), (IMAGE, image),
             (RAISER, blobs.read("hub", RAISER))]
    for name, body in files:
        with open(os.path.join(ctl.servedir, name), "wb") as f:
            f.write(body)
        res = ctl.call("fetch", timeout=300, url="/f/" + name,
                       path="%s/%s" % (DIR, name), mode=0o644)
        if not res.get("ok"):
            log.debug("could not put %s on the unit: %s" % (name, res.get("error")))
            return False
        if res.get("bytes") != len(body):
            log.debug("%s arrived as %s bytes, not %d"
                      % (name, res.get("bytes"), len(body)))
            return False
    return True


def raise_it(ctl):
    """Write the switch that puts the page in front, at this boot and after."""
    ctl.sh("mkdir -p %s" % os.path.dirname(control.FLAG_PATH), check=False)
    ctl.sh("printf '%%s' '%s' > %s" % (SWITCH, control.FLAG_PATH), check=False)
    back = ctl.sh("cat %s 2>/dev/null" % control.FLAG_PATH, check=False)
    return is_ours(back)


def point(host):
    """Tell the unit what to draw. Setting the URL is what loads it."""
    chan = dapi.Session(host, timeout=25.0)
    try:
        for name, value in ((SETUP_DONE, True), (APP_URL, URL), (OOB_URL, URL)):
            chan.set_value(name, value)
        # Not restartWale: changing the URL already makes the launcher send
        # `loadUrl` to the browser, and restarting it here only means the raise
        # below has to race a browser that is coming up.
        for method, args in (("setUrl", [URL]), ("setOobUrl", [URL])):
            try:
                chan.call("appManager", method, args)
            except Exception as e:
                log.debug("appManager.%s: %s" % (method, e))
    finally:
        chan.close()


def bring_forward(host, tries=6, gap=5.0):
    """Put the page in front of the launcher's own screen.

    This has to be done to a browser that has settled. Measured on K0008009:
    sent straight after `restartWale` it reaches the instance that is going
    away - the log says `Raise window WEBAPP` and the screen does not change -
    while the same command to a browser that has been up a while works. The
    `:show:raise` switch is not a substitute: a view created raised is still
    behind the launcher's Qt screen by the time anyone looks.

    So it is sent late, and more than once, because a run ends either side of
    a reboot.
    """
    for n in range(tries):
        try:
            chan = dapi.Session(host, timeout=20.0)
            try:
                chan.call("appManager", "sendCmd",
                          ["_WALE_", "URI://raise?app=WEBAPP"])
                return True
            finally:
                chan.close()
        except Exception as e:
            log.debug("bringing the splash forward (%d of %d): %s" % (n + 1, tries, e))
            if n + 1 < tries:
                time.sleep(gap)
    return False


def leave(ctl, host):
    """Leave the unit showing the picture. Never raises, never fails a run."""
    try:
        if not put(ctl):
            return False
        if not raise_it(ctl):
            log.debug("the switch that brings the page forward did not stay")
            return False
        point(host)
    except Exception as e:
        log.debug("the splash screen did not go on: %s: %s"
                  % (e.__class__.__name__, e))
        log.warn("could not leave the splash screen on this unit; it is "
                 "unlocked all the same and comes up to Dolby's own screen")
        return False
    log.ok("this unit shows the splash screen instead of Dolby's setup page, "
           "on this boot and every one after it")
    return True
