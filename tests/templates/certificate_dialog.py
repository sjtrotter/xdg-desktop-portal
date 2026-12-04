# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: Copyright © the xdg-desktop-portal contributors
#
# This file is formatted with Python Black
# mypy: disable-error-code="misc"

import fcntl
import os

import dbus
import dbus.service
from dbusmock import MOCK_IFACE
from gi.repository import GLib

from tests.templates.certificate_handler import UnixFDService

BUS_NAME = "org.freedesktop.impl.portal.Test"
MAIN_OBJ = "/org/freedesktop/portal/desktop"
SYSTEM_BUS = False
MAIN_IFACE = "org.freedesktop.impl.portal.experimental.Certificate1"


def load(mock, parameters=None):
    parameters = parameters or {}
    mock.dialog_parameters = parameters
    mock.dialog_answers = list(parameters.get("answers", []))
    mock.dialogs = {}
    mock.pin_faults = {}
    mock.pending_dialogs = {}
    mock.pin_scripts = {
        method: list(parameters.get(method, []))
        for method in ("RequestPin", "ShowPinPad", "ConfirmFinalTry")
    }
    mock.frontend = None
    if parameters.get("fd-aware", False):
        mock.fd_service = UnixFDService(mock)
    mock.AddProperties(MAIN_IFACE, {"version": dbus.UInt32(2)})


@dbus.service.method(
    MAIN_IFACE,
    in_signature="oossa{sv}",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
)
def ChooseCertificate(
    self, handle, dialog, app_id, parent_window, view, cb_success, cb_error
):
    script = self.dialog_answers.pop(0) if self.dialog_answers else {}

    def reply():
        if script.get("error", False):
            cb_error(
                dbus.exceptions.DBusException(
                    "Dialog failed", name="org.freedesktop.DBus.Error.Failed"
                )
            )
        else:
            cb_success(
                script.get("response", 0),
                dbus.Dictionary(
                    script.get("results", {"candidate_id": dbus.UInt64(42)}),
                    signature="sv",
                ),
            )

    self.dialogs[dialog] = (cb_success, reply)
    if not script.get("hold", False):
        self.dialogs[dialog] = (None, None)
        reply()


def pin_dialog(self, method, handle, dialog, cb_success, cb_error):
    answers = self.pin_scripts[method]
    script = answers.pop(0) if answers else {}

    def reply():
        self.pending_dialogs.pop((method, dialog), None)
        if dialog in self.dialogs:
            self.dialogs[dialog] = (None, None)
        if script.get("error", False):
            cb_error(
                dbus.exceptions.DBusException(
                    "Dialog failed", name="org.freedesktop.DBus.Error.Failed"
                )
            )
            return
        response = script.get("response", 0)
        results = dict(script.get("results", {}))
        if method == "RequestPin" and response == 0:
            fd = os.memfd_create(
                "certificate-test-pin", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
            )
            try:
                os.write(fd, str(self.dialog_parameters.get("pin", "1234")).encode())
                fcntl.fcntl(
                    fd,
                    fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL,
                )
                results["pin"] = dbus.types.UnixFd(fd)
            finally:
                os.close(fd)
            self.pin_faults[str(handle)] = str(script.get("fd_fault", ""))
        cb_success(response, dbus.Dictionary(results, signature="sv"))

    self.dialogs[dialog] = (None if script.get("late", False) else cb_success, reply)
    if script.get("hold", False):
        self.pending_dialogs[(method, dialog)] = reply
    else:
        reply()


@dbus.service.method(
    MAIN_IFACE,
    in_signature="oossa{sv}",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
)
def RequestPin(self, handle, dialog, app_id, parent_window, view, cb_success, cb_error):
    pin_dialog(self, "RequestPin", handle, dialog, cb_success, cb_error)


@dbus.service.method(
    MAIN_IFACE,
    in_signature="oossa{sv}",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
)
def ShowPinPad(self, handle, dialog, app_id, parent_window, view, cb_success, cb_error):
    pin_dialog(self, "ShowPinPad", handle, dialog, cb_success, cb_error)


@dbus.service.method(
    MAIN_IFACE,
    in_signature="ooa{sv}",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
)
def ConfirmFinalTry(self, handle, dialog, view, cb_success, cb_error):
    pin_dialog(self, "ConfirmFinalTry", handle, dialog, cb_success, cb_error)


@dbus.service.method(MAIN_IFACE, in_signature="oa{sv}", out_signature="")
def UpdateDialog(self, dialog, view):
    if self.dialog_parameters.get("update-error", False):
        raise dbus.exceptions.DBusException(
            "Update failed", name="org.freedesktop.DBus.Error.Failed"
        )


@dbus.service.method(MOCK_IFACE, in_signature="so", out_signature="")
def ReleaseDialog(self, method, dialog):
    self.pending_dialogs[(method, dialog)]()


@dbus.service.method(MOCK_IFACE, in_signature="aa{sv}", out_signature="")
def SetPinScript(self, answers):
    self.pin_scripts["RequestPin"] = list(answers)


@dbus.service.method(MOCK_IFACE, in_signature="aa{sv}", out_signature="")
def SetConfirmScript(self, answers):
    self.pin_scripts["ConfirmFinalTry"] = list(answers)


@dbus.service.method(MOCK_IFACE, in_signature="saa{sv}", out_signature="")
def SetDialogScript(self, method, answers):
    self.pin_scripts[method] = list(answers)


@dbus.service.method(MOCK_IFACE, in_signature="o", out_signature="")
def Dismiss(self, dialog):
    self.fd_service.connection.emit_signal(
        self.frontend,
        MAIN_OBJ,
        MAIN_IFACE,
        "DialogDismissed",
        GLib.Variant("(o)", (dialog,)),
    )


@dbus.service.method(MAIN_IFACE, in_signature="oa{sv}", out_signature="")
def UpdateChooser(self, dialog, view):
    if self.dialog_parameters.get("update-error", False):
        raise dbus.exceptions.DBusException(
            "Update failed", name="org.freedesktop.DBus.Error.Failed"
        )


@dbus.service.method(MAIN_IFACE, in_signature="o", out_signature="")
def CloseDialog(self, dialog):
    cb_success, _ = self.dialogs.pop(dialog, (None, None))
    if cb_success:
        cb_success(1, dbus.Dictionary({}, signature="sv"))


@dbus.service.method(MAIN_IFACE, in_signature="sa{sv}", out_signature="a{sv}")
def GetCapabilities(self, app_id, options):
    if self.dialog_parameters.get("capabilities-error", False):
        raise dbus.exceptions.DBusException(
            "Display unavailable", name="org.freedesktop.DBus.Error.Failed"
        )
    return {"has_display": self.dialog_parameters.get("has-display", True)}


@dbus.service.method(MOCK_IFACE, in_signature="o", out_signature="")
def ReleaseChooser(self, dialog):
    _, reply = self.dialogs[dialog]
    self.dialogs[dialog] = (None, None)
    reply()


@dbus.service.method(MOCK_IFACE, in_signature="", out_signature="")
def ReleaseName(self):
    def release():
        if hasattr(self, "fd_service"):
            self.fd_service.bus_call("ReleaseName", GLib.Variant("(s)", (BUS_NAME,)))
        else:
            self.connection.release_name(BUS_NAME)
        return GLib.SOURCE_REMOVE

    GLib.idle_add(release)
