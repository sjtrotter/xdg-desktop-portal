# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: Copyright © the xdg-desktop-portal contributors
#
# This file is formatted with Python Black

import fcntl
import os
import signal
from pathlib import Path

import dbus
import dbus.lowlevel
import pytest

import tests.xdp_utils as xdp
from tests.test_certificate import (
    INTERFACE,
    SIGN_OPTIONS,
    acquire_credential,
    create_session,
    credential,
    sign,
)
from tests.test_certificate_handler import (
    HANDLER,
    PATH,
    REPLACEMENT,
    answer,
    assert_closed_once,
    finish,
    script,
    start_request,
    wait_calls,
)


@pytest.fixture
def xdp_overwrite_env():
    return {"XDG_DESKTOP_PORTAL_ENABLE_EXPERIMENTAL": "Certificate1"}


@pytest.fixture
def required_templates():
    return {"certificate_dialog": {}, "certificate_handler": {}}


PIN_VIEW = {
    "protected_path": False,
    "status_code": dbus.UInt32(2),
    "token_label": "Test card",
    "context_specific": True,
}


def pin_step(instance=2, token=301, kind="pin", **view):
    return {
        "instance": dbus.UInt64(instance),
        "step": kind,
        "token": dbus.UInt64(token),
        "deadline": dbus.UInt64(9999999999),
        "view": dbus.Dictionary(
            {**PIN_VIEW, "protected_path": kind != "pin", **view}, signature="sv"
        ),
    }


def pin_config(kind="pin", handler=None, impl=None):
    return {
        "certificate_handler": {
            "fd-aware": True,
            "Acquire": script(answer(credential())),
            "Sign": script(answer(pin_step(kind=kind))),
            **(handler or {}),
        },
        "certificate_dialog": {"fd-aware": True, **(impl or {})},
    }


def begin_sign(dbus_con, lifetime=None):
    intf = xdp.get_iface(dbus_con, INTERFACE)
    session = create_session(dbus_con, intf)
    options = {"purpose": "client_auth"}
    if lifetime is not None:
        options["requested_lifetime"] = dbus.UInt32(lifetime)
    assert acquire_credential(dbus_con, intf, session, options).response == 0
    request, errors = start_request(dbus_con, intf, "Sign", session, SIGN_OPTIONS)
    return intf, session, request, errors


def assert_signature(response):
    assert response.response == 0
    assert bytes(response.results["signature"]) == b"signature"
    assert (
        not {"pin", "token", "view", "step", "instance", "deadline"}
        & response.results.keys()
    )


def fd_count(pid):
    try:
        return len(list(Path(f"/proc/{pid}/fd").iterdir()))
    except (PermissionError, FileNotFoundError) as error:
        pytest.skip(f"Cannot inspect frontend fd table: {error}")


class TestCertificateHandlerPin:
    @pytest.fixture
    def required_templates(self):
        return pin_config()

    def test_typed_pin(self, portals, dbus_con, xdp_app_info, xdg_desktop_portal):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        session = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, session).response == 0
        baseline = fd_count(xdg_desktop_portal.pid)
        request, errors = start_request(
            dbus_con, intf, "Sign", session, dict(SIGN_OPTIONS, operation_id="pin-op")
        )
        response = finish(request, errors)
        assert_signature(response)
        assert response.results["operation_id"] == "pin-op"
        assert set(response.results) == {"signature", "operation_id"}
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        args = wait_calls(impl, "RequestPin")[0][1]
        assert args[:1] == [request.handle]
        assert args[2:4] == [xdp_app_info.app_id, "parent-window"]
        assert args[4] == PIN_VIEW
        received = handler.GetPinCalls()
        assert len(received) == 1
        record = dict(received[0])
        assert bytes(record.pop("content")) == b"1234"
        assert record == {
            "handle": request.handle,
            "token": 301,
            "fd_count": 1,
            "index": 0,
            "is_regular": True,
            "size": 4,
            "seals": fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL,
        }
        assert handler.GetMethodCalls("Cancel") == []
        assert_closed_once(impl, args[1])
        xdp.wait_for(lambda: fd_count(xdg_desktop_portal.pid) == baseline)

    @pytest.mark.parametrize(
        "template_params",
        [
            pin_config(
                handler={
                    "SubmitPin": script(
                        answer(pin_step(token=302, status_code=dbus.UInt32(1)))
                    )
                }
            )
        ],
    )
    def test_incorrect_then_correct(self, portals, dbus_con):
        _, _, request, errors = begin_sign(dbus_con)
        assert_signature(finish(request, errors))
        impl = xdp.get_mock_iface(dbus_con)
        calls = wait_calls(impl, "RequestPin", 2)
        assert len(calls) == 2
        assert calls[0][1][1] == calls[1][1][1]
        assert calls[0][1][4] == PIN_VIEW
        assert calls[1][1][4] == {**PIN_VIEW, "status_code": dbus.UInt32(1)}
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        assert [r["token"] for r in handler.GetPinCalls()] == [301, 302]
        assert_closed_once(impl, calls[0][1][1])

    @pytest.mark.parametrize(
        "template_params",
        [
            pin_config(
                handler={
                    "SubmitPin": script(
                        answer(pin_step(token=302, status_code=dbus.UInt32(1)))
                    )
                },
                impl={
                    "RequestPin": script(
                        answer(fd_fault="no_fd"),
                        answer(fd_fault="two_fds"),
                        answer(),
                        answer(fd_fault="missing_pin"),
                        answer(fd_fault="index_1"),
                    )
                },
            )
        ],
    )
    def test_new_round_resets_transport_failure_count(self, portals, dbus_con):
        _, _, request, errors = begin_sign(dbus_con)
        assert_signature(finish(request, errors))
        impl = xdp.get_mock_iface(dbus_con)
        shown = wait_calls(impl, "RequestPin", 6)
        assert len(shown) == 6
        assert len({str(args[1]) for _, args in shown}) == 1
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        assert [r["token"] for r in handler.GetPinCalls()] == [301, 302]
        assert handler.GetMethodCalls("Cancel") == []
        assert_closed_once(impl)

    @pytest.mark.parametrize(
        "fault",
        [
            "no_fd",
            "two_fds",
            "index_1",
            "missing_pin",
            "mistyped_pin",
            "pin_transport",
            "invalid_pin",
        ],
    )
    @pytest.mark.parametrize("failures", [1, 3])
    def test_transport_failures(self, portals, dbus_con, fault, failures):
        # Scripts are installed before starting Sign, without restarting services.
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        if fault == "invalid_pin":
            handler.SetPinScript(
                script(
                    *[
                        answer({"reason": "invalid_pin"}, response=2)
                        for _ in range(failures)
                    ]
                )
            )
        else:
            answers = [
                (
                    answer({"reason": "pin_transport"}, response=2)
                    if fault == "pin_transport"
                    else answer(fd_fault=fault)
                )
                for _ in range(failures)
            ]
            impl.SetPinScript(script(*answers))
        _, _, request, errors = begin_sign(dbus_con)
        response = finish(request, errors)
        if failures == 3:
            assert response.response == 2
            assert response.results == {"reason": "no_display"}
            cancels = wait_calls(handler, "Cancel")
            assert len(cancels) == 1
            assert cancels[0][1] == [request.handle]
        else:
            assert_signature(response)
            assert handler.GetMethodCalls("Cancel") == []
        shown = wait_calls(impl, "RequestPin", failures if failures == 3 else 2)
        assert len(shown) == (failures if failures == 3 else 2)
        assert len({str(args[1]) for _, args in shown}) == 1
        assert all(args[4] == PIN_VIEW for _, args in shown)
        assert all(r["token"] == 301 for r in handler.GetPinCalls())
        assert_closed_once(impl, shown[0][1][1])

    @pytest.mark.parametrize(
        "template_params",
        [
            pin_config(
                handler={
                    "SubmitPin": script(answer({"reason": "invalid_pin"}, response=2))
                },
                impl={
                    "RequestPin": script(
                        answer(fd_fault="two_fds"),
                        answer(),
                        answer({"reason": "pin_transport"}, response=2),
                    )
                },
            )
        ],
    )
    def test_mixed_transport_failures_share_limit(self, portals, dbus_con):
        _, _, request, errors = begin_sign(dbus_con)
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "no_display"}
        impl = xdp.get_mock_iface(dbus_con)
        assert len(wait_calls(impl, "RequestPin", 3)) == 3
        assert len(wait_calls(xdp.get_mock_iface(dbus_con, HANDLER), "Cancel")) == 1
        assert_closed_once(impl)

    @pytest.mark.parametrize(
        "template_params",
        [
            pin_config(
                handler={
                    "SubmitPin": script(answer({"reason": "stale_step"}, response=2))
                }
            )
        ],
    )
    def test_submit_stale_step(self, portals, dbus_con):
        _, _, request, errors = begin_sign(dbus_con)
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "backend_protocol_error"}
        assert len(wait_calls(xdp.get_mock_iface(dbus_con, HANDLER), "Cancel")) == 1
        assert_closed_once(xdp.get_mock_iface(dbus_con))

    @pytest.mark.parametrize(
        "template_params",
        [pin_config(handler={"SubmitPin": script(answer(hold=True))})],
    )
    def test_updates_and_dismissal(self, portals, dbus_con, xdg_desktop_portal):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        session = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, session).response == 0
        baseline = fd_count(xdg_desktop_portal.pid)
        request, errors = start_request(dbus_con, intf, "Sign", session, SIGN_OPTIONS)
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        dialog = wait_calls(impl, "RequestPin")[0][1][1]
        wait_calls(handler, "SubmitPin")
        # Descriptors must be gone even while login is pending.
        xdp.wait_for(lambda: fd_count(xdg_desktop_portal.pid) == baseline)
        impl.Dismiss(PATH + "/certificate/dialog/other")
        foreign = dbus.bus.BusConnection(os.environ["DBUS_SESSION_BUS_ADDRESS"])
        try:
            message = dbus.lowlevel.SignalMessage(
                PATH,
                "org.freedesktop.impl.portal.experimental.Certificate1",
                "DialogDismissed",
            )
            message.set_destination(
                dbus_con.get_name_owner("org.freedesktop.portal.Desktop")
            )
            message.append(dialog, signature="o")
            foreign.send_message(message)
            foreign.flush()
            handler.Update(
                request.handle,
                dbus.UInt64(99),
                dbus.UInt64(301),
                {"status_code": dbus.UInt32(1), "status": "forged"},
            )
            handler.Update(
                request.handle,
                dbus.UInt64(2),
                dbus.UInt64(301),
                {"busy": True, "status_code": dbus.UInt32(0), "status": "working"},
            )
            updates = wait_calls(impl, "UpdateDialog")
            assert updates == [
                (
                    updates[0][0],
                    [
                        dialog,
                        {
                            "busy": True,
                            "status_code": dbus.UInt32(0),
                            "status": "working",
                        },
                    ],
                )
            ]
            assert request.response is None
            impl.Dismiss(dialog)
            response = finish(request, errors)
            assert response.response == 1
            assert response.results == {}
            assert len(wait_calls(handler, "Cancel")) == 1
            assert_closed_once(impl, dialog)
            handler.Release("SubmitPin", request.handle)
            intf.GetCapabilities({})
            assert request.response == response
            assert not session.closed
        finally:
            foreign.close()

    @pytest.mark.parametrize(
        "template_params",
        [pin_config(impl={"RequestPin": script(answer(hold=True))})],
    )
    def test_unexpected_dismissal_during_request_pin(self, portals, dbus_con):
        _, _, request, errors = begin_sign(dbus_con)
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        dialog = wait_calls(impl, "RequestPin")[0][1][1]
        impl.Dismiss(dialog)
        assert finish(request, errors).response == 1
        assert len(wait_calls(handler, "Cancel")) == 1
        assert handler.GetPinCalls() == []
        assert_closed_once(impl, dialog)

    @pytest.mark.parametrize("phase", ["RequestPin", "SubmitPin"])
    @pytest.mark.parametrize("ending", ["timeout", "close"])
    def test_ended_or_closed(
        self, portals, dbus_con, phase, ending, xdg_desktop_portal
    ):
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl.SetPinScript(
            script(answer(hold=True, late=True))
            if phase == "RequestPin"
            else script(answer())
        )
        if phase == "SubmitPin":
            handler.SetPinScript(script(answer(hold=True)))
        intf = xdp.get_iface(dbus_con, INTERFACE)
        session = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, session).response == 0
        baseline = fd_count(xdg_desktop_portal.pid)
        request, errors = start_request(dbus_con, intf, "Sign", session, SIGN_OPTIONS)
        target = impl if phase == "RequestPin" else handler
        wait_calls(target, phase)
        dialog = wait_calls(impl, "RequestPin")[0][1][1]
        if ending == "timeout":
            handler.End(request.handle, dbus.UInt64(2), 2, {"reason": "timeout"})
            response = finish(request, errors)
            assert response.response == 2
            assert response.results == {"reason": "timeout"}
            assert handler.GetMethodCalls("Cancel") == []
        else:
            request.close()
            assert wait_calls(handler, "Cancel")[0][1] == [request.handle]
            assert request.response is None
        assert_closed_once(impl, dialog)
        if phase == "RequestPin":
            forwarded = []
            impl.connect_to_signal(
                "PinReplyForwarded", lambda *args: forwarded.append(args)
            )
            impl.ReleaseDialog(phase, dialog)
            xdp.wait_for(lambda: forwarded)
        else:
            handler.Release(phase, request.handle)
        # A method round trip after the released reply drains frontend dispatch.
        intf.GetCapabilities({})
        xdp.wait_for(lambda: fd_count(xdg_desktop_portal.pid) == baseline)
        assert not errors
        if phase == "RequestPin":
            assert handler.GetPinCalls() == []
        assert not session.closed

    @pytest.mark.parametrize(
        "template_params",
        [pin_config(impl={"RequestPin": script(answer(hold=True, late=True))})],
    )
    def test_close_with_pin_reply_queued(self, portals, dbus_con, xdg_desktop_portal):
        intf, _, request, errors = begin_sign(dbus_con)
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        dialog = wait_calls(impl, "RequestPin")[0][1][1]
        baseline = fd_count(xdg_desktop_portal.pid)
        forwarded = []
        impl.connect_to_signal(
            "PinReplyForwarded", lambda *args: forwarded.append(args)
        )
        # Queue Close and a successful fd reply while dispatch is stopped. The
        # relay has no await between receipt and send, so this tests the boundary
        # without adding a production-only scheduling hook.
        os.kill(xdg_desktop_portal.pid, signal.SIGSTOP)
        try:
            close_replies = []
            close_errors = []
            request.request_interface.Close(
                reply_handler=lambda: close_replies.append(True),
                error_handler=close_errors.append,
            )
            dbus_con.flush()
            impl.ReleaseDialog("RequestPin", dialog)
            xdp.wait_for(lambda: forwarded)
        finally:
            os.kill(xdg_desktop_portal.pid, signal.SIGCONT)
        xdp.wait_for(lambda: close_replies or close_errors)
        assert not close_errors
        assert len(wait_calls(handler, "Cancel")) == 1
        assert_closed_once(impl, dialog)
        intf.GetCapabilities({})
        xdp.wait_for(lambda: fd_count(xdg_desktop_portal.pid) == baseline)
        assert handler.GetPinCalls() == []
        assert request.response is None
        assert not errors

    @pytest.mark.parametrize(
        "template_params",
        [pin_config(impl={"RequestPin": script(answer(fd_fault="two_fds"))})],
    )
    def test_fd_fault_closes_copies(self, portals, dbus_con, xdg_desktop_portal):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        session = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, session).response == 0
        baseline = fd_count(xdg_desktop_portal.pid)
        assert_signature(sign(dbus_con, intf, session))
        assert_closed_once(xdp.get_mock_iface(dbus_con))
        xdp.wait_for(lambda: fd_count(xdg_desktop_portal.pid) == baseline)

    @pytest.mark.parametrize(
        "template_params,phase",
        [
            (
                pin_config(
                    handler={
                        "SubmitPin": script(
                            answer({"reason": "token_removed"}, response=2, hold=True)
                        )
                    }
                ),
                "SubmitPin",
            ),
            (pin_config(impl={"RequestPin": script(answer(hold=True))}), "RequestPin"),
        ],
    )
    def test_removal_reason_outranks_grant_gone(self, portals, dbus_con, phase):
        intf, session, request, errors = begin_sign(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        if phase == "SubmitPin":
            wait_calls(handler, "SubmitPin")
            handler.ReleaseAndInvalidate(
                "SubmitPin", request.handle, session.handle, "token_removed"
            )
        else:
            wait_calls(impl, "RequestPin")
            handler.EndAndInvalidate(
                request.handle,
                dbus.UInt64(2),
                dbus.UInt32(2),
                {"reason": "token_removed"},
                session.handle,
                "token_removed",
            )
        response = finish(request, errors)
        assert response.response == 2
        assert response.results["reason"] == "token_removed"
        assert handler.GetMethodCalls("Cancel") == []
        assert_closed_once(impl)

    @pytest.mark.parametrize(
        "template_params,phase",
        [
            (pin_config(handler={"SubmitPin": script(answer(hold=True))}), "SubmitPin"),
            (pin_config(impl={"RequestPin": script(answer(hold=True))}), "RequestPin"),
        ],
    )
    def test_expiry_cancels_pin_step(self, portals, dbus_con, phase):
        intf, session, request, errors = begin_sign(dbus_con, lifetime=1)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        wait_calls(handler if phase == "SubmitPin" else impl, phase)
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "grant_gone"}
        assert len(wait_calls(handler, "Cancel")) == 1
        assert_closed_once(impl)
        if phase == "SubmitPin":
            handler.Release("SubmitPin", request.handle)
        xdp.wait_for(lambda: session.closed)

    @pytest.mark.parametrize(
        "template_params",
        [pin_config(handler={"Sign": script(answer(pin_step(kind="pin_pad")))})],
    )
    def test_pin_pad(self, portals, dbus_con):
        _, _, request, errors = begin_sign(dbus_con)
        assert_signature(finish(request, errors))
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        shown = wait_calls(impl, "ShowPinPad")[0][1]
        assert shown[4] == {**PIN_VIEW, "protected_path": True}
        assert wait_calls(handler, "Ready")[0][1] == [request.handle, 301]
        assert handler.GetPinCalls() == []
        assert impl.GetMethodCalls("RequestPin") == []
        assert_closed_once(impl, shown[1])

    @pytest.mark.parametrize("accepted", [True, False])
    def test_final_try(self, portals, dbus_con, accepted):
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        handler.SetSignScript(script(answer(pin_step(kind="pin_pad"))))
        handler.SetReadyScript(
            script(answer(pin_step(token=302, kind="confirm", final_try=True)))
        )
        impl.SetConfirmScript(script(answer(response=0 if accepted else 1)))
        _, _, request, errors = begin_sign(dbus_con)
        response = finish(request, errors)
        if accepted:
            assert_signature(response)
        else:
            assert response.response == 1
            assert response.results == {}
        shown = wait_calls(impl, "ShowPinPad")[0][1]
        confirmed = wait_calls(impl, "ConfirmFinalTry")[0][1]
        assert confirmed == [
            request.handle,
            shown[1],
            {**PIN_VIEW, "protected_path": True, "final_try": True},
        ]
        assert wait_calls(handler, "Confirm")[0][1] == [request.handle, 302, accepted]
        assert len(impl.GetMethodCalls("ShowPinPad")) == 1
        assert handler.GetMethodCalls("Cancel") == []
        assert_closed_once(impl, shown[1])

    @pytest.mark.parametrize(
        "template_params",
        [pin_config(kind="pin_pad", handler={"Ready": script(answer(hold=True))})],
    )
    def test_pin_pad_dismissed(self, portals, dbus_con):
        _, _, request, errors = begin_sign(dbus_con)
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        dialog = wait_calls(impl, "ShowPinPad")[0][1][1]
        wait_calls(handler, "Ready")
        impl.Dismiss(dialog)
        assert finish(request, errors).response == 1
        assert len(wait_calls(handler, "Cancel")) == 1
        assert_closed_once(impl, dialog)
        handler.Release("Ready", request.handle)

    @pytest.mark.parametrize("method", ["RequestPin", "ShowPinPad", "ConfirmFinalTry"])
    @pytest.mark.parametrize("failure", ["cancel", "failure", "error"])
    def test_pin_dialog_failures(self, portals, dbus_con, method, failure):
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        kind = {
            "RequestPin": "pin",
            "ShowPinPad": "pin_pad",
            "ConfirmFinalTry": "confirm",
        }[method]
        handler.SetSignScript(script(answer(pin_step(kind=kind))))
        impl.SetDialogScript(
            method,
            script(
                answer(error=True)
                if failure == "error"
                else answer(response=1 if failure == "cancel" else 2)
            ),
        )
        _, _, request, errors = begin_sign(dbus_con)
        response = finish(request, errors)
        assert response.response == (1 if failure == "cancel" else 2)
        assert response.results == (
            {} if failure == "cancel" else {"reason": "no_display"}
        )
        if method == "ConfirmFinalTry" and failure == "cancel":
            assert handler.GetMethodCalls("Cancel") == []
            assert wait_calls(handler, "Confirm")[0][1] == [request.handle, 301, False]
        else:
            assert len(wait_calls(handler, "Cancel")) == 1
        assert_closed_once(impl)

    @pytest.mark.parametrize(
        "template_params",
        [
            pin_config(
                handler={
                    "SubmitPin": script(answer(pin_step(token=302, kind="pin_pad"))),
                    "Ready": script(answer(pin_step(token=303, kind="confirm"))),
                }
            )
        ],
    )
    def test_family_change_closes_old_dialog(self, portals, dbus_con):
        _, _, request, errors = begin_sign(dbus_con)
        assert_signature(finish(request, errors))
        impl = xdp.get_mock_iface(dbus_con)
        typed = wait_calls(impl, "RequestPin")[0][1][1]
        pad = wait_calls(impl, "ShowPinPad")[0][1][1]
        assert typed != pad
        assert wait_calls(impl, "ConfirmFinalTry")[0][1][1] == pad
        closes = wait_calls(impl, "CloseDialog", 2)
        assert [args[0] for _, args in closes] == [typed, pad]

    @pytest.mark.parametrize(
        "template_params",
        [
            pin_config(
                handler={
                    "Sign": script(
                        answer(pin_step()), answer(pin_step(instance=3, token=401))
                    ),
                    "SubmitPin": script(answer(hold=True), answer(hold=True)),
                }
            )
        ],
    )
    def test_concurrent_signs_have_separate_dialogs(self, portals, dbus_con):
        intf, session, first, first_errors = begin_sign(dbus_con)
        second, second_errors = start_request(
            dbus_con, intf, "Sign", session, SIGN_OPTIONS
        )
        impl = xdp.get_mock_iface(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        dialogs = wait_calls(impl, "RequestPin", 2)
        wait_calls(handler, "SubmitPin", 2)
        assert dialogs[0][1][1] != dialogs[1][1][1]
        first.close()
        assert wait_calls(handler, "Cancel")[0][1] == [first.handle]
        handler.Release("SubmitPin", second.handle)
        assert_signature(finish(second, second_errors))
        handler.Release("SubmitPin", first.handle)
        assert first.response is None
        assert not first_errors
        closes = wait_calls(impl, "CloseDialog", 2)
        assert sorted(str(args[0]) for _, args in closes) == sorted(
            str(args[1]) for _, args in dialogs
        )

    @pytest.mark.parametrize(
        "template_params",
        [
            pin_config(
                handler={
                    "Sign": script(
                        answer(pin_step()),
                        answer(pin_step(instance=3, token=401), hold=True),
                    ),
                    "SubmitPin": script(answer(hold=True)),
                }
            )
        ],
    )
    def test_queued_sign_inherits_prompt(self, portals, dbus_con):
        intf, session, first, first_errors = begin_sign(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        wait_calls(handler, "SubmitPin")
        second, errors = start_request(dbus_con, intf, "Sign", session, SIGN_OPTIONS)
        wait_calls(handler, "Sign", 2)
        assert len(impl.GetMethodCalls("RequestPin")) == 1
        assert second.response is None
        first.close()
        wait_calls(handler, "Cancel")
        handler.Release("Sign", second.handle)
        assert_signature(finish(second, errors))
        dialogs = wait_calls(impl, "RequestPin", 2)
        assert dialogs[0][1][1] != dialogs[1][1][1]
        assert [r["token"] for r in handler.GetPinCalls()] == [301, 401]
        assert len(wait_calls(impl, "CloseDialog", 2)) == 2
        handler.Release("SubmitPin", first.handle)
        assert first.response is None
        assert not first_errors


class TestCertificateHandlerPinOwner:
    @pytest.fixture
    def required_templates(self):
        params = pin_config(handler={"SubmitPin": script(answer(hold=True))})
        params["certificate_handler:" + REPLACEMENT] = {
            "replacement": {"fd-aware": True}
        }
        return params

    @pytest.mark.parametrize("replace", [False, True])
    def test_owner_change_during_submit(self, portals, dbus_con, replace):
        intf, session, request, errors = begin_sign(dbus_con)
        handler = xdp.get_mock_iface(dbus_con, dbus_con.get_name_owner(HANDLER))
        replacement = xdp.get_mock_iface(dbus_con, REPLACEMENT)
        impl = xdp.get_mock_iface(dbus_con)
        wait_calls(handler, "SubmitPin")
        invalidated = []
        intf.connect_to_signal(
            "GrantInvalidated", lambda *args: invalidated.append(args)
        )
        if replace:
            replacement.TakeName()
        else:
            handler.ReleaseName()
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "backend_gone"}
        xdp.wait_for(lambda: session.closed and invalidated)
        assert invalidated == [(session.handle, "backend_gone")]
        assert len(wait_calls(handler, "Cancel")) == 1
        assert_closed_once(impl)
        handler.Release("SubmitPin", request.handle)
        if not replace:
            replacement.TakeName()
        assert create_session(dbus_con, intf).handle
