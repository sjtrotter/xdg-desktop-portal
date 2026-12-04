# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: Copyright © the xdg-desktop-portal contributors
#
# This file is formatted with Python Black

import os

import dbus
import dbus.lowlevel
import pytest

import tests.xdp_utils as xdp
from tests.templates.certificate_handler import chooser
from tests.test_certificate import (
    INTERFACE,
    SIGN_OPTIONS,
    acquire_credential,
    create_session,
    credential,
    sign,
)

HANDLER = "org.freedesktop.impl.portal.desktop.certificate"
HANDLER_IFACE = "org.freedesktop.handler.portal.experimental.Certificate1"
REPLACEMENT = "org.freedesktop.impl.portal.CertificateReplacement"
PATH = "/org/freedesktop/portal/desktop"


@pytest.fixture
def xdp_overwrite_env():
    return {"XDG_DESKTOP_PORTAL_ENABLE_EXPERIMENTAL": "Certificate1"}


@pytest.fixture
def required_templates():
    return {"certificate_dialog": {}, "certificate_handler": {}}


def answer(results=None, response=0, **kwargs):
    script = {"response": dbus.UInt32(response), **kwargs}
    if results is not None:
        script["results"] = dbus.Dictionary(results, signature="sv")
    return dbus.Dictionary(script, signature="sv")


def script(*answers):
    return dbus.Array(answers, signature="a{sv}")


def wait_calls(mock, method, count=1):
    xdp.wait_for(lambda: len(mock.GetMethodCalls(method)) >= count)
    return mock.GetMethodCalls(method)


def start_request(dbus_con, intf, method, session=None, options=None):
    request = xdp.Request(dbus_con, intf)
    errors = []
    replies = []
    options = dict(options or {})
    options["handle_token"] = request.handle_token
    args = [] if session is None else [session.handle, "parent-window"]
    getattr(intf, method)(
        *args,
        options,
        reply_handler=replies.append,
        error_handler=errors.append,
    )
    xdp.wait_for(lambda: errors or replies)
    assert not errors
    assert replies == [request.handle]
    return request, errors


def finish(request, errors):
    xdp.wait_for(lambda: errors or request.response)
    assert not errors
    assert request.response
    return request.response


def assert_closed_once(impl, dialog=None):
    calls = wait_calls(impl, "CloseDialog")
    assert len(calls) == 1
    if dialog is not None:
        assert calls[0][1] == [dialog]


class TestCertificateHandler:
    def test_create_session(self, portals, dbus_con, xdp_app_info):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        calls = handler.GetMethodCalls("CreateSession")
        assert len(calls) == 1
        handle, session_handle, app_id, identity, options = calls[0][1]
        assert handle.startswith(PATH + "/request/")
        assert session_handle == session.handle
        assert app_id == xdp_app_info.app_id
        assert identity == options == {}
        assert impl.GetMethodCalls("CreateSession") == []
        assert impl.GetMethodCalls("AcquireCredential") == []
        assert handler.HasSession(session.handle)
        session.close()
        xdp.wait_for(lambda: not handler.HasSession(session.handle))

    @pytest.mark.parametrize(
        "template_params",
        [
            {"certificate_handler": {"CreateSession": script(answer(response=2))}},
            {"certificate_handler": {"CreateSession": script(answer(error=True))}},
        ],
    )
    def test_create_failure(self, portals, dbus_con):
        request = xdp.Request(dbus_con, xdp.get_iface(dbus_con, INTERFACE))
        response = request.call("CreateSession", options={})
        assert response.response == 2
        assert "session_handle" not in response.results

    @pytest.mark.parametrize("activation_token", [None, "app-token"])
    def test_acquire_chooser(self, portals, dbus_con, xdp_app_info, activation_token):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        options = {"purpose": "client_auth", "requested_lifetime": dbus.UInt32(120)}
        if activation_token is not None:
            options["activation_token"] = activation_token
        request = xdp.Request(dbus_con, intf)
        response = request.call(
            "AcquireCredential",
            session_handle=session.handle,
            parent_window="parent-window",
            options=options,
        )
        assert response.response == 0
        assert bytes(response.results["certificate_der"]) == b"certificate"
        assert response.results["expires_at"] > 0
        assert list(response.results["supported_mechanisms"]) == ["ECDSA"]
        assert list(response.results["permitted_operations"]) == ["sign"]
        assert (
            not {"instance", "step", "token", "deadline", "view"}
            & response.results.keys()
        )
        acquire = handler.GetMethodCalls("Acquire")[0][1]
        assert acquire[:2] == [request.handle, session.handle]
        assert acquire[2]["lifetime"] == 120
        assert "handle_token" not in acquire[2]
        shown = impl.GetMethodCalls("ChooseCertificate")[0][1]
        assert shown[0] == request.handle
        assert shown[1].startswith(PATH + "/certificate/dialog/")
        assert shown[2:4] == [xdp_app_info.app_id, "parent-window"]
        expected = {"revision": dbus.UInt64(1)}
        if activation_token is not None:
            expected["activation_token"] = activation_token
        assert shown[4] == expected
        assert handler.GetMethodCalls("Choose")[0][1] == [request.handle, 101, 42]
        assert impl.GetMethodCalls("AcquireCredential") == []
        assert_closed_once(impl, shown[1])

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_dialog": {"answers": script(answer(hold=True))}}],
    )
    def test_updates_and_ended(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        request, errors = start_request(
            dbus_con, intf, "AcquireCredential", session, {"purpose": "client_auth"}
        )
        dialog = wait_calls(impl, "ChooseCertificate")[0][1][1]
        view = dbus.Dictionary(
            {"revision": dbus.UInt64(2), "activation_token": "untrusted"},
            signature="sv",
        )
        handler.Update(request.handle, dbus.UInt64(99), dbus.UInt64(101), view)
        handler.Update(PATH + "/other", dbus.UInt64(1), dbus.UInt64(101), view)
        handler.Update(request.handle, dbus.UInt64(1), dbus.UInt64(999), view)
        handler.Update(request.handle, dbus.UInt64(1), dbus.UInt64(101), view)
        updates = wait_calls(impl, "UpdateChooser")
        assert len(updates) == 1
        assert updates[0][1] == [dialog, {"revision": 2}]
        assert not request.response
        handler.End(request.handle, dbus.UInt64(99), 2, {"reason": "wrong-instance"})
        handler.End(request.handle, dbus.UInt64(1), 2, {"reason": "timeout"})
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "timeout"}
        assert handler.GetMethodCalls("Choose") == []
        assert_closed_once(impl, dialog)

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_handler": {"Choose": script(answer(chooser(1, 202)))}}],
    )
    def test_stale_choice_reuses_dialog(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, session).response == 0
        shown = impl.GetMethodCalls("ChooseCertificate")
        assert len(shown) == 2
        assert shown[0][1][1] == shown[1][1][1]
        assert [args[1] for _, args in handler.GetMethodCalls("Choose")] == [101, 202]
        assert_closed_once(impl, shown[0][1][1])

    @pytest.mark.parametrize(
        "template_params",
        [
            {
                "certificate_handler": {
                    "Choose": script(answer({"reason": "stale_step"}, response=2))
                }
            }
        ],
    )
    def test_stale_step_is_protocol_error(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        response = acquire_credential(dbus_con, intf, create_session(dbus_con, intf))
        assert response.response == 2
        assert response.results == {"reason": "backend_protocol_error"}
        assert len(wait_calls(handler, "Cancel")) == 1
        assert_closed_once(impl)

    @pytest.mark.parametrize(
        "template_params",
        [
            {
                "certificate_handler": {
                    "Acquire": script(answer(credential(), hold=True))
                }
            },
            {
                "certificate_handler": {
                    "Choose": script(answer(credential(), hold=True))
                }
            },
        ],
    )
    def test_close_pending_handler_call(self, portals, dbus_con, template_params):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        request, errors = start_request(
            dbus_con, intf, "AcquireCredential", session, {"purpose": "client_auth"}
        )
        method = next(iter(template_params["certificate_handler"]))
        wait_calls(handler, method)
        request.close()
        assert wait_calls(handler, "Cancel")[0][1] == [request.handle]
        assert not handler.HasGrant(session.handle)
        handler.Release(method, request.handle)
        xdp.wait_for(lambda: session.closed)
        xdp.wait_for(lambda: not handler.HasSession(session.handle))
        assert not handler.HasGrant(session.handle)
        assert not errors
        assert request.response is None
        if method == "Choose":
            assert_closed_once(impl)
        else:
            assert impl.GetMethodCalls("CloseDialog") == []
            assert impl.GetMethodCalls("ChooseCertificate") == []

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_dialog": {"answers": script(answer(hold=True))}}],
    )
    def test_close_chooser(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        request, errors = start_request(
            dbus_con, intf, "AcquireCredential", session, {"purpose": "client_auth"}
        )
        dialog = wait_calls(impl, "ChooseCertificate")[0][1][1]
        request.close()
        assert wait_calls(handler, "Cancel")[0][1] == [request.handle]
        assert_closed_once(impl, dialog)
        assert handler.GetMethodCalls("Choose") == []
        assert not handler.HasGrant(session.handle)
        assert request.response is None
        assert not errors

    @pytest.mark.parametrize(
        "template_params,expected_response,expected_results",
        [
            ({"certificate_dialog": {"answers": script(answer(response=1))}}, 1, {}),
            (
                {"certificate_dialog": {"answers": script(answer(response=2))}},
                2,
                {"reason": "no_display"},
            ),
            (
                {"certificate_dialog": {"answers": script(answer(error=True))}},
                2,
                {"reason": "no_display"},
            ),
        ],
    )
    def test_dialog_failure(
        self, portals, dbus_con, expected_response, expected_results
    ):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        response = acquire_credential(dbus_con, intf, create_session(dbus_con, intf))
        assert response.response == expected_response
        assert response.results == expected_results
        assert len(wait_calls(handler, "Cancel")) == 1
        assert_closed_once(impl)

    def test_session_invalidated_is_private(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        session = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, session).response == 0
        owner_signals = []
        intf.connect_to_signal(
            "GrantInvalidated", lambda *args: owner_signals.append(args)
        )
        other = dbus.bus.BusConnection(os.environ["DBUS_SESSION_BUS_ADDRESS"])
        other_signals = []
        other.add_signal_receiver(
            lambda *args: other_signals.append(args),
            signal_name="GrantInvalidated",
            dbus_interface=INTERFACE,
        )
        try:
            handler.InvalidateSession(session.handle, "token_removed")
            xdp.wait_for(lambda: session.closed and owner_signals)
            versions = []
            properties = dbus.Interface(
                xdp.get_xdp_dbus_object(other), "org.freedesktop.DBus.Properties"
            )
            properties.Get(
                INTERFACE,
                "version",
                reply_handler=versions.append,
                error_handler=versions.append,
            )
            xdp.wait_for(lambda: versions)
            assert versions == [1]
            assert owner_signals == [(session.handle, "token_removed")]
            assert other_signals == []
        finally:
            other.close()

    @pytest.mark.parametrize(
        "template_params,has_display",
        [
            ({}, True),
            ({"certificate_dialog": {"has-display": False}}, False),
            ({"certificate_dialog": {"capabilities-error": True}}, False),
        ],
    )
    def test_capabilities(self, portals, dbus_con, xdp_app_info, has_display):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        capabilities = intf.GetCapabilities({})
        assert list(capabilities["purposes"]) == ["client_auth", "signing"]
        assert list(capabilities["operations"]) == ["sign"]
        assert list(capabilities["mechanisms"]) == ["RSA_PSS", "ECDSA"]
        assert capabilities["max_grant_lifetime"] == 3600
        assert not capabilities["protected_authentication_path"]
        assert capabilities["has_display"] == has_display
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        assert handler.GetMethodCalls("GetCapabilities")[0][1] == [
            xdp_app_info.app_id,
            {},
        ]
        impl = xdp.get_mock_iface(dbus_con)
        assert impl.GetMethodCalls("GetCapabilities")[0][1] == [xdp_app_info.app_id, {}]

    @pytest.mark.parametrize(
        "template_params", [{"certificate_handler": {"capabilities-error": True}}]
    )
    def test_handler_capabilities_failure(self, portals, dbus_con):
        with pytest.raises(dbus.exceptions.DBusException):
            xdp.get_iface(dbus_con, INTERFACE).GetCapabilities({})

    def test_sign_final(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        session = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, session).response == 0
        response = sign(
            dbus_con, intf, session, dict(SIGN_OPTIONS, operation_id="app-op")
        )
        assert response.response == 0
        assert bytes(response.results["signature"]) == b"signature"
        assert response.results["operation_id"] == "app-op"
        assert set(response.results) == {"signature", "operation_id"}
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        args = handler.GetMethodCalls("Sign")[0][1]
        assert args[1] == session.handle
        assert "operation_id" not in args[2]
        assert xdp.get_mock_iface(dbus_con).GetMethodCalls("Sign") == []

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_handler": {"Sign": script(answer({"step": "pin"}))}}],
    )
    def test_sign_step_is_unsupported(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        session = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, session).response == 0
        response = sign(dbus_con, intf, session)
        assert response.response == 2
        assert response.results == {"reason": "unsupported"}
        assert len(wait_calls(xdp.get_mock_iface(dbus_con, HANDLER), "Cancel")) == 1

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_handler": {"Sign": script(answer(hold=True))}}],
    )
    def test_close_sign(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, session).response == 0
        request, errors = start_request(dbus_con, intf, "Sign", session, SIGN_OPTIONS)
        wait_calls(handler, "Sign")
        request.close()
        assert wait_calls(handler, "Cancel")[0][1] == [request.handle]
        handler.Release("Sign", request.handle)
        assert request.response is None
        assert not errors
        # The only dialog belonged to the earlier acquisition.
        assert_closed_once(impl)

    @pytest.mark.parametrize(
        "template_params",
        [
            {
                "certificate_handler": {
                    "Acquire": script(answer(chooser(1), hold=True))
                },
                "certificate_dialog": {"answers": script(answer(hold=True))},
            }
        ],
    )
    def test_updates_before_step_are_coalesced(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        request, errors = start_request(
            dbus_con, intf, "AcquireCredential", session, {"purpose": "client_auth"}
        )
        wait_calls(handler, "Acquire")
        for revision in (2, 3):
            handler.Update(
                request.handle,
                dbus.UInt64(1),
                dbus.UInt64(101),
                {"revision": dbus.UInt64(revision), "activation_token": "service"},
            )
        handler.Release("Acquire", request.handle)
        dialog = wait_calls(impl, "ChooseCertificate")[0][1][1]
        updates = wait_calls(impl, "UpdateChooser")
        assert len(updates) == 1
        assert updates[0][1] == [dialog, {"revision": 3}]
        impl.ReleaseChooser(dialog)
        assert finish(request, errors).response == 0
        assert_closed_once(impl, dialog)

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_handler": {"CreateSession": script(answer(hold=True))}}],
    )
    def test_session_closed_during_creation(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        request, errors = start_request(dbus_con, intf, "CreateSession")
        path = wait_calls(handler, "CreateSession")[0][1][1]
        session = xdp.Session(dbus_con, path)
        session.close()
        handler.Release("CreateSession", request.handle)
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "session_closed"}
        xdp.wait_for(lambda: not handler.HasSession(path))

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_handler": {"CreateSession": script(answer(hold=True))}}],
    )
    def test_close_pending_create(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        request, errors = start_request(dbus_con, intf, "CreateSession")
        path = wait_calls(handler, "CreateSession")[0][1][1]
        request.close()
        wait_calls(handler, "Cancel")
        handler.Release("CreateSession", request.handle)
        xdp.wait_for(lambda: not handler.HasSession(path))
        assert request.response is None
        assert not errors

    @pytest.mark.parametrize(
        "template_params",
        [
            {
                "certificate_dialog": {
                    "answers": script(answer(hold=True)),
                    "update-error": True,
                }
            }
        ],
    )
    def test_update_error_cancels_operation(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        request, errors = start_request(
            dbus_con, intf, "AcquireCredential", session, {"purpose": "client_auth"}
        )
        wait_calls(impl, "ChooseCertificate")
        handler.Update(
            request.handle,
            dbus.UInt64(1),
            dbus.UInt64(101),
            {"revision": dbus.UInt64(2)},
        )
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "no_display"}
        assert len(wait_calls(handler, "Cancel")) == 1
        assert_closed_once(impl)

    @pytest.mark.skipif(
        not xdp.run_long_tests(), reason="Discovery beyond 30 s needs long mode"
    )
    @pytest.mark.parametrize(
        "template_params",
        [
            {
                "certificate_handler": {
                    "Acquire": script(answer(chooser(1), hold=True))
                },
                "certificate_dialog": {"answers": script(answer(hold=True))},
            }
        ],
    )
    def test_close_chooser_after_long_discovery(self, portals, dbus_con, xdp_app_info):
        if not isinstance(xdp_app_info, xdp.AppInfoHost):
            pytest.skip("The discovery delay is independent of the app identity")
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        request, errors = start_request(
            dbus_con, intf, "AcquireCredential", session, {"purpose": "client_auth"}
        )
        wait_calls(handler, "Acquire")
        xdp.wait(31000)
        handler.Release("Acquire", request.handle)
        dialog = wait_calls(impl, "ChooseCertificate")[0][1][1]
        request.close()
        assert wait_calls(handler, "Cancel")[0][1] == [request.handle]
        assert_closed_once(impl, dialog)
        assert request.response is None
        assert not errors

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_dialog": {"answers": script(answer(hold=True))}}],
    )
    def test_impl_gone_cancels_chooser(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(
            dbus_con, dbus_con.get_name_owner("org.freedesktop.impl.portal.Test")
        )
        session = create_session(dbus_con, intf)
        request, errors = start_request(
            dbus_con, intf, "AcquireCredential", session, {"purpose": "client_auth"}
        )
        dialog = wait_calls(impl, "ChooseCertificate")[0][1][1]
        impl.ReleaseName()
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "no_display"}
        assert len(wait_calls(handler, "Cancel")) == 1
        assert_closed_once(impl, dialog)
        assert not session.closed


class TestCertificateHandlerOwner:
    @pytest.fixture
    def required_templates(self):
        return {
            "certificate_dialog": {},
            "certificate_handler": {},
            "certificate_handler:" + REPLACEMENT: {"name": REPLACEMENT},
        }

    @pytest.mark.parametrize("replace", [False, True])
    @pytest.mark.parametrize(
        "template_params",
        [
            {
                "certificate_handler": {
                    "Acquire": script(
                        answer(credential()), answer(credential(), hold=True)
                    )
                }
            }
        ],
    )
    def test_owner_change_fences_grants_and_acquire(self, portals, dbus_con, replace):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        old_owner = dbus_con.get_name_owner(HANDLER)
        handler = xdp.get_mock_iface(dbus_con, old_owner)
        replacement = xdp.get_mock_iface(dbus_con, REPLACEMENT)
        granted = create_session(dbus_con, intf)
        assert acquire_credential(dbus_con, intf, granted).response == 0
        pending = create_session(dbus_con, intf)
        signals = []
        intf.connect_to_signal("GrantInvalidated", lambda *args: signals.append(args))
        request, errors = start_request(
            dbus_con, intf, "AcquireCredential", pending, {"purpose": "client_auth"}
        )
        wait_calls(handler, "Acquire", 2)
        if replace:
            replacement.TakeName()
        else:
            handler.ReleaseName()
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "backend_gone"}
        xdp.wait_for(lambda: granted.closed and pending.closed)
        assert signals == [(granted.handle, "backend_gone")]
        handler.Release("Acquire", request.handle)
        if not replace:
            replacement.TakeName()
        new_session = create_session(dbus_con, intf)
        assert replacement.HasSession(new_session.handle)
        assert len(handler.GetMethodCalls("CreateSession")) == 2
        assert len(replacement.GetMethodCalls("CreateSession")) == 1
        assert dbus_con.get_name_owner(HANDLER) != old_owner

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_handler": {"CreateSession": script(answer(hold=True))}}],
    )
    def test_pending_create_is_fenced(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, dbus_con.get_name_owner(HANDLER))
        replacement = xdp.get_mock_iface(dbus_con, REPLACEMENT)
        request, errors = start_request(dbus_con, intf, "CreateSession")
        session_handle = wait_calls(handler, "CreateSession")[0][1][1]
        replacement.TakeName()
        response = finish(request, errors)
        assert response.response == 2
        assert response.results == {"reason": "backend_gone"}
        handler.Release("CreateSession", request.handle)
        xdp.wait_for(lambda: not handler.HasSession(session_handle))
        assert create_session(dbus_con, intf).handle

    @pytest.mark.parametrize(
        "template_params",
        [{"certificate_dialog": {"answers": script(answer(hold=True))}}],
    )
    def test_foreign_signals_ignored(self, portals, dbus_con):
        intf = xdp.get_iface(dbus_con, INTERFACE)
        handler = xdp.get_mock_iface(dbus_con, HANDLER)
        impl = xdp.get_mock_iface(dbus_con)
        session = create_session(dbus_con, intf)
        request, errors = start_request(
            dbus_con, intf, "AcquireCredential", session, {"purpose": "client_auth"}
        )
        dialog = wait_calls(impl, "ChooseCertificate")[0][1][1]
        foreign = dbus.bus.BusConnection(os.environ["DBUS_SESSION_BUS_ADDRESS"])
        try:
            for member, signature, args in [
                ("SessionInvalidated", "os", [session.handle, "forged"]),
                (
                    "OperationEnded",
                    "otua{sv}",
                    [request.handle, 1, 2, {"reason": "forged"}],
                ),
                (
                    "OperationUpdated",
                    "otta{sv}",
                    [request.handle, 1, 101, {"revision": dbus.UInt64(999)}],
                ),
            ]:
                message = dbus.lowlevel.SignalMessage(PATH, HANDLER_IFACE, member)
                message.set_destination(
                    dbus_con.get_name_owner("org.freedesktop.portal.Desktop")
                )
                message.append(*args, signature=signature)
                foreign.send_message(message)
            foreign.flush()
            # A real update is a barrier after the forged traffic.
            handler.Update(
                request.handle,
                dbus.UInt64(1),
                dbus.UInt64(101),
                {"revision": dbus.UInt64(2)},
            )
            updates = wait_calls(impl, "UpdateChooser")
            assert len(updates) == 1
            assert updates[0][1] == [dialog, {"revision": 2}]
            assert request.response is None
            assert not session.closed
            impl.ReleaseChooser(dialog)
            assert finish(request, errors).response == 0
            assert_closed_once(impl, dialog)
        finally:
            foreign.close()
