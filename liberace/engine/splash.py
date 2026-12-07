"""Leave the unit showing something of its own instead of Dolby's setup screen.

An unlocked hub still comes up to "Connect your conference phone to the hub
using an ethernet cable", which is both wrong and a poor way to find out
whether the unlock worked. This puts a picture there instead, and it stays:
the unit shows it on every boot afterwards, with nothing attached and nobody
watching.

Two things make it safe to do at all, both measured on K0008009:

  * `/usr/dolby/data` is ext4, read-write and has about 880 MB free, so the
    picture lives beside the unit's own state. The rootfs is a read-only
    squashfs and is never touched.
  * the hub already has a supported way of being told what to draw. Setting
    `Dvms.HubApp.Url` is followed, in the unit's own log, by `UI - Sending
    URI://loadUrl ... to _WALE_` and then `WALE - Loading url:`. Nothing is
    patched or replaced to make this happen.

**Nothing here may fail an unlock.** It runs after the flash work is finished
and verified, every call is guarded, and the worst case is a unit that is
unlocked and still shows Dolby's screen.

The page sizes the picture to fit rather than to fill: it grows until one side
meets the edge and stops, so no part of it is ever cropped and the rest of the
screen stays black. That is done with `max-width`/`max-height` on the image
instead of `object-fit`, so the element's own box is the drawn picture - which
keeps an eight-year-old browser engine out of the decision, and lets the size
be measured from off the box and checked. Verified at 1920x1080, 1920x1200,
1600x1200, 1280x1024 and 1280x960: drawn size equalled the computed fit every
time.
"""
import os

from . import blobs, dapi, log

# Beside the unit's own data, deliberately not under `stage.HUB_DIR`, which the
# tidy-up deletes at the end of every run.
DIR = "/usr/dolby/data/splash"
IMAGE = "splash.jpg"
URL = "file://%s/index.html" % DIR

# The settings that decide what the hub draws. SetupCompleted matters as much
# as the URL: a unit whose out-of-box setup was never finished runs no app at
# all, which is the state its own log calls "No apps to load for OOB".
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


def put(ctl):
    """Put the picture and its page on the unit. True if both are there."""
    want = {"index.html": page_bytes(), IMAGE: blobs.read(IMAGE)}
    ctl.sh("mkdir -p %s" % DIR, check=False)
    for name, body in want.items():
        with open(os.path.join(ctl.servedir, name), "wb") as f:
            f.write(body)
        res = ctl.call("fetch", timeout=300, url="/f/" + name,
                       path="%s/%s" % (DIR, name), mode=0o644)
        if not res.get("ok"):
            log.warn("could not put %s on the unit: %s" % (name, res.get("error")))
            return False
        if res.get("bytes") != len(body):
            log.warn("%s arrived as %s bytes, not %d"
                     % (name, res.get("bytes"), len(body)))
            return False
    return True


def point(host):
    """Tell the unit to draw the page. True once it has taken all three."""
    chan = dapi.Session(host, timeout=25.0)
    try:
        for name, value in ((SETUP_DONE, True), (APP_URL, URL), (OOB_URL, URL)):
            chan.set_value(name, value)
        for method, args in (("setUrl", [URL]), ("setOobUrl", [URL]),
                             ("restartWale", None)):
            try:
                chan.call("appManager", method, args)
            except Exception as e:
                # Each of these exists only on some firmware. The settings
                # above are what actually decide it; these just save a wait.
                log.debug("appManager.%s: %s" % (method, e))
        return True
    finally:
        chan.close()


def leave(ctl, host):
    """Leave the unit showing the picture. Never raises, never fails a run."""
    try:
        if not put(ctl):
            return False
        point(host)
    except Exception as e:
        log.debug("the splash screen did not go on: %s: %s"
                  % (e.__class__.__name__, e))
        log.warn("could not leave the splash screen on this unit; it is "
                 "unlocked all the same and will come up to Dolby's own screen")
        return False
    log.ok("this unit now shows the splash screen instead of Dolby's setup "
           "page, on this boot and every one after it")
    return True
