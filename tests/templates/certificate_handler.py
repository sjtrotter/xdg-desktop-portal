# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: Copyright © the xdg-desktop-portal contributors
#
# This file is formatted with Python Black
# mypy: disable-error-code="misc"

import dbus
import dbus.service
from dbusmock import MOCK_IFACE, DBusMockObject
from gi.repository import GLib

from tests.templates.certificate import DEFAULT_CAPABILITIES, DEFAULT_CREDENTIAL

BUS_NAME = "org.freedesktop.impl.portal.desktop.certificate"
FIXED_NAME = "org.freedesktop.impl.portal.desktop.certificate"
MAIN_OBJ = "/org/freedesktop/portal/desktop"
SYSTEM_BUS = False
MAIN_IFACE = "org.freedesktop.handler.portal.experimental.Certificate1"


class HandlerSession(DBusMockObject):
    @dbus.service.method(
        "org.freedesktop.impl.portal.Session", in_signature="", out_signature=""
    )
    def Close(self):
        mock = self.mock_data
        mock.grants.discard(self.path)
        mock.sessions.discard(self.path)
        mock.RemoveObject(self.path)
        mock.EmitSignal(MOCK_IFACE, "SessionClosed", "o", [self.path])


def load(mock, parameters=None):
    parameters = parameters or {}
    owner = mock.connection.get_name_owner(FIXED_NAME)
    if owner == mock.connection.get_unique_name():
        mock.connection.request_name(FIXED_NAME, dbus.bus.NAME_FLAG_ALLOW_REPLACEMENT)
    else:
        # The second service has independent scripts despite fixture overrides.
        parameters = parameters.get("replacement", {})
    mock.handler_parameters = parameters
    mock.scripts = {
        method: list(parameters.get(method, []))
        for method in ("CreateSession", "Acquire", "Choose", "Sign")
    }
    mock.pending = []
    mock.sessions = set()
    mock.grants = set()
    mock.instances = {}
    mock.next_instance = 0
    mock.frontend = None


def emit(self, name, signature, args):
    self.EmitSignalDetailed(
        MAIN_IFACE, name, signature, args, {"destination": self.frontend}
    )


def chooser(instance, token=101):
    return {
        "instance": dbus.UInt64(instance),
        "step": "chooser",
        "token": dbus.UInt64(token),
        "deadline": dbus.UInt64(9999999999),
        "view": dbus.Dictionary(
            {"revision": dbus.UInt64(1), "activation_token": "service-token"},
            signature="sv",
        ),
    }


def respond(self, method, handle, session, default, cb_success, cb_error):
    script = self.scripts[method].pop(0) if self.scripts[method] else {}
    results = dict(script.get("results", default))
    results.setdefault("instance", dbus.UInt64(self.instances.get(handle, 0)))
    response = script.get("response", 0)

    def reply():
        if script.get("error", False):
            cb_error(
                dbus.exceptions.DBusException(
                    "Scripted handler error", name="org.freedesktop.DBus.Error.Failed"
                )
            )
        else:
            if (
                response == 0
                and "certificate_der" in results
                and session in self.sessions
            ):
                self.grants.add(session)
            cb_success(response, dbus.Dictionary(results, signature="sv"))
        self.EmitSignal(MOCK_IFACE, "ReplySent", "so", [method, handle])

    if script.get("hold", False):
        self.pending.append((method, str(handle), reply))
    else:
        reply()


@dbus.service.method(
    MAIN_IFACE,
    in_signature="oosa{sv}a{sv}",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
    sender_keyword="sender",
)
def CreateSession(
    self,
    handle,
    session_handle,
    app_id,
    identity,
    options,
    cb_success,
    cb_error,
    sender,
):
    self.frontend = sender
    self.AddObject(
        session_handle,
        "org.freedesktop.impl.portal.Session",
        {},
        [],
        mock_class=HandlerSession,
        mock_data=self,
    )
    self.sessions.add(session_handle)
    respond(self, "CreateSession", handle, session_handle, {}, cb_success, cb_error)


@dbus.service.method(
    MAIN_IFACE,
    in_signature="ooa{sv}",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
    sender_keyword="sender",
)
def Acquire(self, handle, session_handle, options, cb_success, cb_error, sender):
    self.frontend = sender
    assert session_handle in self.sessions
    self.next_instance += 1
    self.instances[handle] = self.next_instance
    respond(
        self,
        "Acquire",
        handle,
        session_handle,
        chooser(self.next_instance),
        cb_success,
        cb_error,
    )


@dbus.service.method(
    MAIN_IFACE,
    in_signature="ott",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
)
def Choose(self, handle, token, candidate_id, cb_success, cb_error):
    calls = self.GetMethodCalls("Acquire")
    session = next(args[1] for _, args in reversed(calls) if args[0] == handle)
    respond(self, "Choose", handle, session, DEFAULT_CREDENTIAL, cb_success, cb_error)


@dbus.service.method(
    MAIN_IFACE,
    in_signature="ooa{sv}",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
)
def Sign(self, handle, session_handle, options, cb_success, cb_error):
    assert session_handle in self.grants
    self.next_instance += 1
    self.instances[handle] = self.next_instance
    respond(
        self,
        "Sign",
        handle,
        session_handle,
        {"signature": dbus.ByteArray(b"signature")},
        cb_success,
        cb_error,
    )


@dbus.service.method(MAIN_IFACE, in_signature="o", out_signature="")
def Cancel(self, handle):
    # Held calls deliberately survive cancellation to exercise late replies.
    pass


@dbus.service.method(MAIN_IFACE, in_signature="sa{sv}", out_signature="a{sv}")
def GetCapabilities(self, app_id, options):
    if self.handler_parameters.get("capabilities-error", False):
        raise dbus.exceptions.DBusException(
            "Capabilities failed", name="org.freedesktop.DBus.Error.Failed"
        )
    return dbus.Dictionary(
        self.handler_parameters.get("capabilities", DEFAULT_CAPABILITIES),
        signature="sv",
    )


@dbus.service.method(MOCK_IFACE, in_signature="so", out_signature="")
def Release(self, method, handle):
    for index, (pending_method, pending_handle, reply) in enumerate(self.pending):
        if pending_method == method and pending_handle == handle:
            self.pending.pop(index)
            reply()
            return
    raise AssertionError(f"No held {method} for {handle}")


@dbus.service.method(MOCK_IFACE, in_signature="o", out_signature="b")
def HasGrant(self, session_handle):
    return session_handle in self.grants


@dbus.service.method(MOCK_IFACE, in_signature="o", out_signature="b")
def HasSession(self, session_handle):
    return session_handle in self.sessions


@dbus.service.method(MOCK_IFACE, in_signature="otta{sv}", out_signature="")
def Update(self, handle, instance, token, view):
    emit(self, "OperationUpdated", "otta{sv}", [handle, instance, token, view])


@dbus.service.method(MOCK_IFACE, in_signature="otua{sv}", out_signature="")
def End(self, handle, instance, response, results):
    emit(self, "OperationEnded", "otua{sv}", [handle, instance, response, results])


@dbus.service.method(MOCK_IFACE, in_signature="os", out_signature="")
def InvalidateSession(self, session_handle, reason):
    emit(self, "SessionInvalidated", "os", [session_handle, reason])


@dbus.service.method(MOCK_IFACE, in_signature="", out_signature="")
def ReleaseName(self):
    def release():
        self.connection.release_name(FIXED_NAME)
        return GLib.SOURCE_REMOVE

    GLib.idle_add(release)


@dbus.service.method(MOCK_IFACE, in_signature="", out_signature="")
def TakeName(self):
    self.connection.request_name(
        FIXED_NAME,
        dbus.bus.NAME_FLAG_ALLOW_REPLACEMENT
        | dbus.bus.NAME_FLAG_REPLACE_EXISTING
        | dbus.bus.NAME_FLAG_DO_NOT_QUEUE,
    )
