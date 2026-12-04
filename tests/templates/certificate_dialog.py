# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: Copyright © the xdg-desktop-portal contributors
#
# This file is formatted with Python Black
# mypy: disable-error-code="misc"

import dbus
import dbus.service
from dbusmock import MOCK_IFACE
from gi.repository import GLib

BUS_NAME = "org.freedesktop.impl.portal.Test"
MAIN_OBJ = "/org/freedesktop/portal/desktop"
SYSTEM_BUS = False
MAIN_IFACE = "org.freedesktop.impl.portal.experimental.Certificate1"


def load(mock, parameters=None):
    parameters = parameters or {}
    mock.dialog_parameters = parameters
    mock.dialog_answers = list(parameters.get("answers", []))
    mock.dialogs = {}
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
        self.connection.release_name(BUS_NAME)
        return GLib.SOURCE_REMOVE

    GLib.idle_add(release)
