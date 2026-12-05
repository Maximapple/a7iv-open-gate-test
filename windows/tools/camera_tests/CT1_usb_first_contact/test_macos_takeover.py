"""Offline checks of the macOS takeover: finding the camera and its card in the I/O Registry, and unmounting the card
before Apple's mass-storage driver is detached. No device is touched: ioreg, diskutil and the USB driver are stubbed.

    python -I -B test_macos_takeover.py        (with pyusb installed; macos/.venv has it)
"""
import plistlib
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ct1_common as c
import ct1_stage2_service as service
import usb.core


def entry(cls, children=(), **props):
    return dict(props, IOObjectClass=cls, IORegistryEntryChildren=list(children))


def camera(pid=0x0DA5):
    """The shape of an A7 IV in Mass Storage mode: interface, Apple's driver, the card as a whole disk and a partition."""
    card = entry("IOMedia", [entry("IOMedia", **{"BSD Name": "disk4s1", "Whole": False})], **{"BSD Name": "disk4", "Whole": True})
    driver = entry("IOUSBMassStorageInterfaceNub", [entry("IOUSBMassStorageDriver", [entry("IOBlockStorageDriver", [card])])])
    interface = entry("IOUSBHostInterface", [driver], idVendor=c.SONY_VID, idProduct=pid, bInterfaceClass=8)
    return entry("IOUSBHostDevice", [interface], idVendor=c.SONY_VID, idProduct=pid, locationID=0x01100000,
                 **{"USB Product Name": "ILCE-7M4"})


def hub(*children):
    port = entry("AppleUSB20HubPort", children)
    return entry("IOUSBHostDevice", [entry("AppleUSB20Hub", [port])], idVendor=0x05E3, idProduct=0x0610)


class FakeSession:
    def __init__(self):
        self.events = []
        self.logged = []
        self.said = []

    def log(self, kind, **fields):
        self.events.append(kind)
        self.logged.append((kind, fields))

    def say(self, text):
        self.said.append(text)


class FakeCtx:
    def __init__(self, device):
        self.device = device

    def managed_claim_interface(self, device, interface):
        assert device is self.device
        device.claimed_interfaces.append(interface)
        device.session.events.append("claim")
        if isinstance(device.claim_error, BaseException):
            raise device.claim_error

    def managed_release_interface(self, device, interface):
        assert device is self.device
        device.released_interfaces.append(interface)
        device.session.events.append("release")
        if isinstance(device.release_error, BaseException):
            raise device.release_error


class FakeUsbDevice:
    def __init__(self, session, active_after_reset=False, claim_error=None, release_error=None):
        self.session = session
        self.active_after_reset = active_after_reset
        self.claim_error = claim_error
        self.release_error = release_error
        self.checked_interfaces = []
        self.claimed_interfaces = []
        self.released_interfaces = []
        self._ctx = FakeCtx(self)

    def is_kernel_driver_active(self, interface):
        self.checked_interfaces.append(interface)
        self.session.events.append("verify")
        if isinstance(self.active_after_reset, BaseException):
            raise self.active_after_reset
        return self.active_after_reset


class FakeBackend:
    def __init__(self, dev):
        self.dev = dev


_UNSET = object()


class FakeDriver:
    def __init__(self, session, refuse=False, backend=_UNSET):
        self.session = session
        self.refuse = refuse
        if backend is not _UNSET:
            self.backend = backend

    def reset(self):
        if self.refuse:
            raise usb.core.USBError("Access denied (insufficient permissions)")
        self.session.events.append("detach")


def fake_run(tops, unmount_code=0):
    def run(cmd, **kwargs):
        if cmd[0] == "ioreg":
            if tops is None:
                raise OSError("ioreg not found")
            return subprocess.CompletedProcess(cmd, 0, stdout=plistlib.dumps(tops, fmt=plistlib.FMT_XML))
        if cmd[:2] == ["diskutil", "unmountDisk"]:
            return subprocess.CompletedProcess(cmd, unmount_code, stdout="done " + cmd[2], stderr="")
        raise AssertionError("unexpected command %r" % cmd)
    return run


class IoregListing(unittest.TestCase):
    def rows(self, tops):
        with mock.patch.object(c.subprocess, "run", fake_run(tops)):
            return c.ioreg_sony_devices()

    def test_direct_camera_lists_its_whole_disk(self):
        rows = self.rows([camera()])
        self.assertEqual([r["disks"] for r in rows], [["disk4"]])
        self.assertEqual(rows[0]["instance_id"], "USB 054C:0DA5 at 0x01100000")

    def test_camera_behind_a_hub_is_found(self):
        self.assertEqual([r["disks"] for r in self.rows([hub(camera())])], [["disk4"]])

    def test_other_vendors_are_left_out(self):
        self.assertEqual(self.rows([hub()]), [])


class Takeover(unittest.TestCase):
    def take_over(self, tops, euid=0, unmount_code=0, refuse=False, active_after_reset=_UNSET,
                  claim_error=None, release_error=None, backend=_UNSET):
        self.session = FakeSession()
        self.dev = None
        if active_after_reset is not _UNSET or claim_error is not None or release_error is not None:
            active = False if active_after_reset is _UNSET else active_after_reset
            self.dev = FakeUsbDevice(self.session, active_after_reset=active,
                                     claim_error=claim_error, release_error=release_error)
            backend = FakeBackend(self.dev)
        driver = FakeDriver(self.session, refuse, backend=backend)
        with mock.patch.object(c.subprocess, "run", fake_run(tops, unmount_code)), \
                mock.patch("os.geteuid", return_value=euid, create=True):     # Windows has no os.geteuid
            service.take_over_from_macos(self.session, driver)
        return self.session.events

    def test_unmounts_before_detaching(self):
        events = self.take_over([hub(camera())])
        self.assertLess(events.index("unmount"), events.index("detach"))

    def test_stops_without_root(self):
        with self.assertRaisesRegex(c.StopTest, "admin rights"):
            self.take_over([camera()], euid=501)

    def test_stops_before_detaching_when_the_camera_is_not_listed(self):
        with self.assertRaisesRegex(c.StopTest, "not found in the macOS I/O Registry"):
            self.take_over([hub()])

    def test_stops_before_detaching_when_the_unmount_fails(self):
        with self.assertRaisesRegex(c.StopTest, "could not unmount"):
            self.take_over([camera()], unmount_code=1)
        self.assertNotIn("detach", self.session.events)

    def test_stops_before_detaching_when_the_listing_fails(self):
        with self.assertRaisesRegex(c.StopTest, "not found in the macOS I/O Registry.*ioreg not found"):
            self.take_over(None)
        self.assertNotIn("detach", self.session.events)

    def test_stops_when_macos_keeps_its_driver(self):
        with self.assertRaisesRegex(c.StopTest, "did not let go.*Terminal"):
            self.take_over([camera()], refuse=True)
        self.assertNotIn("macOS let go of the camera", self.session.said)
        self.assertIn("macos_detach_failed", self.session.events)

    def test_normal_detach_verifies_interface_and_reports_release(self):
        events = self.take_over([camera()], active_after_reset=False)
        self.assertEqual(self.dev.checked_interfaces, [0])
        self.assertEqual(self.dev.claimed_interfaces, [0])
        self.assertEqual(self.dev.released_interfaces, [0])
        self.assertLess(events.index("unmount"), events.index("detach"))
        self.assertLess(events.index("detach"), events.index("verify"))
        self.assertLess(events.index("verify"), events.index("claim"))
        self.assertLess(events.index("claim"), events.index("release"))
        self.assertIn("macOS let go of the camera", self.session.said)

    def test_stops_when_claim_interface_fails_despite_inactive_kernel_driver(self):
        with self.assertRaisesRegex(c.StopTest, "did not let go.*out of resources.*Terminal.*Nothing was sent"):
            self.take_over([camera()], active_after_reset=False,
                           claim_error=usb.core.USBError("IOCreatePlugInInterfaceForService: out of resources"))
        self.assertEqual(self.dev.checked_interfaces, [0])
        self.assertEqual(self.dev.claimed_interfaces, [0])
        self.assertEqual(self.dev.released_interfaces, [])
        self.assertNotIn("macOS let go of the camera", self.session.said)
        self.assertTrue(any(kind == "macos_claim_failed" and fields.get("interface") == 0
                            and "out of resources" in fields.get("error", "")
                            for kind, fields in self.session.logged))

    def test_continues_when_claim_probe_release_raises_usb_error(self):
        self.take_over([camera()], active_after_reset=False, release_error=usb.core.USBError("busy"))
        self.assertEqual(self.dev.claimed_interfaces, [0])
        self.assertEqual(self.dev.released_interfaces, [0])
        self.assertIn("macOS let go of the camera", self.session.said)
        self.assertTrue(any(kind == "note" and "release" in fields.get("text", "")
                            for kind, fields in self.session.logged))

    def test_stops_when_detach_is_a_silent_noop(self):
        with self.assertRaisesRegex(c.StopTest, "did not let go.*Terminal"):
            self.take_over([camera()], active_after_reset=True)
        self.assertEqual(self.dev.checked_interfaces, [0])
        self.assertNotIn("macOS let go of the camera", self.session.said)
        self.assertIn(("macos_detach_still_active", {"interface": 0}), self.session.logged)

    def test_stops_when_detach_verification_raises_usb_error(self):
        with self.assertRaisesRegex(c.StopTest, "did not let go.*Other error.*Terminal"):
            self.take_over([camera()], active_after_reset=usb.core.USBError("Other error"))
        self.assertEqual(self.dev.checked_interfaces, [0])
        self.assertNotIn("macOS let go of the camera", self.session.said)
        self.assertTrue(any(kind == "macos_detach_check_failed" and fields.get("interface") == 0
                            and "Other error" in fields.get("error", "")
                            for kind, fields in self.session.logged))

    def test_continues_when_backend_does_not_implement_kernel_driver_check(self):
        self.take_over([camera()], active_after_reset=NotImplementedError("unsupported"))
        self.assertEqual(self.dev.checked_interfaces, [0])
        self.assertIn("macOS let go of the camera", self.session.said)

    def test_continues_when_driver_has_no_backend_dev(self):
        for label, backend in (
            ("no_backend_attr", _UNSET),
            ("backend_none", None),
            ("dev_none", FakeBackend(None)),
            ("dev_without_check", FakeBackend(object())),
        ):
            with self.subTest(case=label):
                events = self.take_over([camera()], backend=backend)
                self.assertIn("detach", events)
                self.assertIn("macOS let go of the camera", self.session.said)


if __name__ == "__main__":
    unittest.main()
