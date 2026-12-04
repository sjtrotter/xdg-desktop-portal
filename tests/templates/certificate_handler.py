# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: Copyright © the xdg-desktop-portal contributors
#
# This file is formatted with Python Black
# mypy: disable-error-code="misc"

import fcntl
import os
import stat

import dbus
import dbus.service
from dbusmock import MOCK_IFACE, DBusMockObject
from gi.repository import Gio, GLib

from tests.templates.certificate import DEFAULT_CAPABILITIES, DEFAULT_CREDENTIAL

BUS_NAME = "org.freedesktop.impl.portal.desktop.certificate"
FIXED_NAME = "org.freedesktop.impl.portal.desktop.certificate"
MAIN_OBJ = "/org/freedesktop/portal/desktop"
SYSTEM_BUS = False
MAIN_IFACE = "org.freedesktop.handler.portal.experimental.Certificate1"


class UnixFDService:
    """Keep dbusmock scripting, with GDBus access to raw fd lists and handles.

    dbus-python turns h into UnixFd and hides the original index and list.
    This adapter owns the mock name and forwards ordinary calls to dbusmock's
    unique name. Only SubmitPin inspection and RequestPin fault injection need
    the wire representation.
    """

    def __init__(self, mock):
        self.mock = mock
        self.backend = mock.connection.get_unique_name()
        self.connection = Gio.DBusConnection.new_for_address_sync(
            os.environ["DBUS_SESSION_BUS_ADDRESS"],
            Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
            None,
            None,
        )
        self.connection.add_filter(self.filter, None)
        self.connection.signal_subscribe(
            self.backend,
            None,
            None,
            None,
            None,
            Gio.DBusSignalFlags.NONE,
            self.signal,
            None,
        )
        name = mock.bus_name.get_name()
        mock.connection.release_name(name)
        self.bus_call("RequestName", GLib.Variant("(su)", (name, 1)))

    def bus_call(self, method, args):
        return self.connection.call_sync(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            method,
            args,
            None,
            Gio.DBusCallFlags.NONE,
            -1,
            None,
        )

    def filter(self, connection, message, incoming, _):
        if incoming and message.get_message_type() == Gio.DBusMessageType.METHOD_CALL:
            GLib.idle_add(self.dispatch, message.copy())
            return None
        return message

    def signal(self, connection, sender, path, interface, member, parameters, _):
        destination = (
            self.mock.frontend
            if interface
            in (MAIN_IFACE, "org.freedesktop.impl.portal.experimental.Certificate1")
            else None
        )
        self.connection.emit_signal(destination, path, interface, member, parameters)

    def dispatch(self, message):
        method = message.get_member()
        if method in (
            "CreateSession",
            "Acquire",
            "ChooseCertificate",
            "RequestPin",
            "ShowPinPad",
            "ConfirmFinalTry",
        ):
            self.mock.frontend = message.get_sender()
        if method == "SubmitPin":
            handle, token, index = message.get_body().unpack()
            fds = message.get_unix_fd_list()
            count = fds.get_length() if fds else 0
            record = {
                "handle": dbus.ObjectPath(handle),
                "token": dbus.UInt64(token),
                "fd_count": dbus.UInt32(count),
                "index": dbus.Int32(index),
            }
            if count == 1 and index == 0:
                fd = fds.get(index)
                try:
                    info = os.fstat(fd)
                    record.update(
                        {
                            "is_regular": stat.S_ISREG(info.st_mode),
                            "size": dbus.UInt64(info.st_size),
                            "seals": dbus.UInt32(fcntl.fcntl(fd, fcntl.F_GET_SEALS)),
                            "content": dbus.ByteArray(os.pread(fd, info.st_size, 0)),
                        }
                    )
                finally:
                    os.close(fd)
            self.mock.pin_received.append(dbus.Dictionary(record, signature="sv"))
            # The raw call was inspected above; dbusmock records the index only.
            message.set_body(GLib.Variant("(ott)", (handle, token, index)))
            message.set_unix_fd_list(None)
            message.set_num_unix_fds(0)

        forwarded = message.copy()
        forwarded.set_sender(None)
        forwarded.set_destination(self.backend)

        def done(connection, result, _):
            received = connection.send_message_with_reply_finish(result)
            reply = received.copy()
            reply.set_sender(None)
            reply.set_destination(message.get_sender())
            reply.set_reply_serial(message.get_serial())
            handle = (
                message.get_body().get_child_value(0).get_string()
                if method == "RequestPin"
                else None
            )
            if (
                method == "RequestPin"
                and reply.get_message_type() == Gio.DBusMessageType.METHOD_RETURN
            ):
                fault = self.mock.pin_faults.pop(handle, "")
                response = reply.get_body().get_child_value(0).get_uint32()
                values = dict(reply.get_body().get_child_value(1).unpack())
                if response == 0:
                    values = {"pin": GLib.Variant("h", 0)}
                    if fault == "no_fd":
                        reply.set_unix_fd_list(None)
                        reply.set_num_unix_fds(0)
                    elif fault == "two_fds":
                        fds = reply.get_unix_fd_list()
                        fd = fds.get(0)
                        try:
                            fds.append(fd)
                        finally:
                            os.close(fd)
                        reply.set_num_unix_fds(fds.get_length())
                    elif fault == "index_1":
                        values["pin"] = GLib.Variant("h", 1)
                    elif fault == "missing_pin":
                        values = {}
                    elif fault == "mistyped_pin":
                        values["pin"] = GLib.Variant("i", 0)
                    reply.set_body(GLib.Variant("(ua{sv})", (response, values)))
            self.connection.send_message(reply, Gio.DBusSendMessageFlags.NONE)
            if method == "RequestPin":
                self.connection.emit_signal(
                    None,
                    MAIN_OBJ,
                    MOCK_IFACE,
                    "PinReplyForwarded",
                    GLib.Variant("(o)", (handle,)),
                )

        self.connection.send_message_with_reply(
            forwarded,
            Gio.DBusSendMessageFlags.NONE,
            2147483647,
            None,
            done,
            None,
        )
        return GLib.SOURCE_REMOVE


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
        for method in (
            "CreateSession",
            "Acquire",
            "Choose",
            "Sign",
            "SubmitPin",
            "Ready",
            "Confirm",
        )
    }
    mock.pending = []
    mock.sessions = set()
    mock.grants = set()
    mock.instances = {}
    mock.next_instance = 0
    mock.frontend = None
    mock.pin_received = []
    if parameters.get("fd-aware", False):
        mock.fd_service = UnixFDService(mock)


def emit(self, name, signature, args):
    if hasattr(self, "fd_service"):
        # Reuse dbus-python's variant conversion, then relay with the real owner.
        destination = self.fd_service.connection.get_unique_name()
    else:
        destination = self.frontend
    self.EmitSignalDetailed(
        MAIN_IFACE, name, signature, args, {"destination": destination}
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
    response = script.get("response", 1 if method == "Confirm" and not default else 0)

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
    if not hasattr(self, "fd_service"):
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
    if not hasattr(self, "fd_service"):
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


# UnixFDService inspects the real oth call before forwarding the index as t.
@dbus.service.method(
    MAIN_IFACE,
    in_signature="ott",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
)
def SubmitPin(self, handle, token, pin, cb_success, cb_error):
    respond(
        self,
        "SubmitPin",
        handle,
        None,
        {"signature": dbus.ByteArray(b"signature")},
        cb_success,
        cb_error,
    )


@dbus.service.method(
    MAIN_IFACE,
    in_signature="ot",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
)
def Ready(self, handle, token, cb_success, cb_error):
    respond(
        self,
        "Ready",
        handle,
        None,
        {"signature": dbus.ByteArray(b"signature")},
        cb_success,
        cb_error,
    )


@dbus.service.method(
    MAIN_IFACE,
    in_signature="otb",
    out_signature="ua{sv}",
    async_callbacks=("cb_success", "cb_error"),
)
def Confirm(self, handle, token, accepted, cb_success, cb_error):
    respond(
        self,
        "Confirm",
        handle,
        None,
        {"signature": dbus.ByteArray(b"signature")} if accepted else {},
        cb_success,
        cb_error,
    )


@dbus.service.method(MOCK_IFACE, in_signature="", out_signature="aa{sv}")
def GetPinCalls(self):
    return dbus.Array(self.pin_received, signature="a{sv}")


@dbus.service.method(MOCK_IFACE, in_signature="aa{sv}", out_signature="")
def SetPinScript(self, answers):
    self.scripts["SubmitPin"] = list(answers)


@dbus.service.method(MOCK_IFACE, in_signature="aa{sv}", out_signature="")
def SetSignScript(self, answers):
    self.scripts["Sign"] = list(answers)


@dbus.service.method(MOCK_IFACE, in_signature="aa{sv}", out_signature="")
def SetReadyScript(self, answers):
    self.scripts["Ready"] = list(answers)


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


@dbus.service.method(MOCK_IFACE, in_signature="soos", out_signature="")
def ReleaseAndInvalidate(self, method, handle, session_handle, reason):
    # The service ends the operation first, then invalidates the session.
    Release(self, method, handle)
    emit(self, "SessionInvalidated", "os", [session_handle, reason])


@dbus.service.method(MOCK_IFACE, in_signature="otua{sv}os", out_signature="")
def EndAndInvalidate(self, handle, instance, response, results, session_handle, reason):
    emit(self, "OperationEnded", "otua{sv}", [handle, instance, response, results])
    emit(self, "SessionInvalidated", "os", [session_handle, reason])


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
        if hasattr(self, "fd_service"):
            self.fd_service.bus_call("ReleaseName", GLib.Variant("(s)", (FIXED_NAME,)))
        else:
            self.connection.release_name(FIXED_NAME)
        return GLib.SOURCE_REMOVE

    GLib.idle_add(release)


@dbus.service.method(MOCK_IFACE, in_signature="", out_signature="")
def TakeName(self):
    if hasattr(self, "fd_service"):
        self.fd_service.bus_call("RequestName", GLib.Variant("(su)", (FIXED_NAME, 7)))
        return
    self.connection.request_name(
        FIXED_NAME,
        dbus.bus.NAME_FLAG_ALLOW_REPLACEMENT
        | dbus.bus.NAME_FLAG_REPLACE_EXISTING
        | dbus.bus.NAME_FLAG_DO_NOT_QUEUE,
    )
