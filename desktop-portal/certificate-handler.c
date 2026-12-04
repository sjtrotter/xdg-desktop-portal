/* SPDX-License-Identifier: LGPL-2.1-or-later
 * SPDX-FileCopyrightText: Copyright © the xdg-desktop-portal contributors
 */

#include "config.h"

#include "certificate-handler.h"

#include "xdp-app-info.h"
#include "xdp-utils.h"

/* The fixed service name is still open for discussion with upstream. */
#define CERTIFICATE_HANDLER_NAME "org.freedesktop.impl.portal.desktop.certificate"
#define CERTIFICATE_HANDLER_IFACE "org.freedesktop.handler.portal.experimental.Certificate1"

typedef struct
{
  GVariant *view;
  uint64_t token;
  GVariant *ended;
} OperationEvent;

typedef struct
{
  CertificateHandler *handler;
  XdpDbusHandlerCertificate1 *proxy;
  XdpRequestDex *request;
  XdpSessionDex *session;
  uint64_t generation;
  uint64_t instance;
  uint64_t token;
  char *dialog;
  char *impl_owner;
  gulong impl_owner_changed;
  GHashTable *events;
  DexPromise *updated;
  DexPromise *impl_error;
} Operation;

struct _CertificateHandler
{
  GObject parent_instance;

  GDBusConnection *connection;
  XdpDbusImplCertificate1 *impl;
  XdpDbusHandlerCertificate1 *proxy;
  char *owner;
  char *observed_owner;
  uint64_t generation;
  DexPromise *changed;
  GHashTable *operations;
  guint owner_subscription;
  guint signal_subscription;
};

G_DEFINE_FINAL_TYPE (CertificateHandler, certificate_handler, G_TYPE_OBJECT)

enum
{
  BACKEND_GONE,
  SESSION_INVALIDATED,
  N_SIGNALS,
};

static guint signals[N_SIGNALS];

static GVariant *
empty_vardict (void)
{
  return g_variant_new_array (G_VARIANT_TYPE ("{sv}"), NULL, 0);
}

static void
operation_event_free (OperationEvent *event)
{
  g_clear_pointer (&event->view, g_variant_unref);
  g_clear_pointer (&event->ended, g_variant_unref);
  g_free (event);
}

static void
certificate_handler_dispose (GObject *object)
{
  CertificateHandler *handler = CERTIFICATE_HANDLER (object);

  if (handler->owner_subscription)
    g_dbus_connection_signal_unsubscribe (handler->connection,
                                          handler->owner_subscription);
  if (handler->signal_subscription)
    g_dbus_connection_signal_unsubscribe (handler->connection,
                                          handler->signal_subscription);
  handler->owner_subscription = 0;
  handler->signal_subscription = 0;
  g_clear_object (&handler->proxy);
  g_clear_object (&handler->impl);
  g_clear_object (&handler->connection);
  g_clear_pointer (&handler->owner, g_free);
  g_clear_pointer (&handler->observed_owner, g_free);
  g_clear_pointer (&handler->operations, g_hash_table_unref);
  dex_clear (&handler->changed);

  G_OBJECT_CLASS (certificate_handler_parent_class)->dispose (object);
}

static void
certificate_handler_class_init (CertificateHandlerClass *klass)
{
  G_OBJECT_CLASS (klass)->dispose = certificate_handler_dispose;

  signals[BACKEND_GONE] =
    g_signal_new ("backend-gone", G_TYPE_FROM_CLASS (klass), G_SIGNAL_RUN_LAST,
                  0, NULL, NULL, NULL, G_TYPE_NONE, 0);
  signals[SESSION_INVALIDATED] =
    g_signal_new ("session-invalidated", G_TYPE_FROM_CLASS (klass), G_SIGNAL_RUN_LAST,
                  0, NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_STRING, G_TYPE_STRING);
}

static void
certificate_handler_init (CertificateHandler *handler)
{
  handler->changed = dex_promise_new ();
  handler->operations = g_hash_table_new (g_str_hash, g_str_equal);
}

static void
on_name_owner_changed (GDBusConnection *connection,
                       const char      *sender,
                       const char      *path,
                       const char      *interface,
                       const char      *signal,
                       GVariant        *parameters,
                       gpointer         user_data)
{
  CertificateHandler *handler = user_data;
  const char *name, *old_owner, *new_owner;

  g_variant_get (parameters, "(&s&s&s)", &name, &old_owner, &new_owner);
  g_free (handler->observed_owner);
  handler->observed_owner = g_strdup (new_owner);

  if (handler->owner && !g_str_equal (handler->owner, new_owner))
    {
      g_autoptr(DexPromise) changed = g_steal_pointer (&handler->changed);

      handler->generation++;
      handler->changed = dex_promise_new ();
      g_clear_object (&handler->proxy);
      g_clear_pointer (&handler->owner, g_free);
      dex_promise_resolve_boolean (changed, TRUE);
      g_signal_emit (handler, signals[BACKEND_GONE], 0);
    }
}

static void
on_handler_signal (GDBusConnection *connection,
                   const char      *sender,
                   const char      *path,
                   const char      *interface,
                   const char      *signal,
                   GVariant        *parameters,
                   gpointer         user_data)
{
  CertificateHandler *handler = user_data;
  Operation *operation;
  OperationEvent *event;
  const char *handle;
  uint64_t instance;

  if (g_strcmp0 (sender, handler->owner) != 0)
    return;

  if (g_str_equal (signal, "SessionInvalidated"))
    {
      const char *reason;

      if (!g_variant_is_of_type (parameters, G_VARIANT_TYPE ("(os)")))
        return;
      g_variant_get (parameters, "(&o&s)", &handle, &reason);
      g_signal_emit (handler, signals[SESSION_INVALIDATED], 0, handle, reason);
      return;
    }

  if (g_str_equal (signal, "OperationUpdated"))
    {
      if (!g_variant_is_of_type (parameters, G_VARIANT_TYPE ("(otta{sv})")))
        return;
    }
  else if (g_str_equal (signal, "OperationEnded"))
    {
      if (!g_variant_is_of_type (parameters, G_VARIANT_TYPE ("(otua{sv})")))
        return;
    }
  else
    return;

  g_variant_get_child (parameters, 0, "&o", &handle);
  g_variant_get_child (parameters, 1, "t", &instance);
  operation = g_hash_table_lookup (handler->operations, handle);
  if (!operation || operation->generation != handler->generation ||
      (operation->instance && operation->instance != instance) || !instance)
    return;

  event = g_hash_table_lookup (operation->events, &instance);
  if (!event)
    {
      uint64_t *key = g_new (uint64_t, 1);

      *key = instance;
      event = g_new0 (OperationEvent, 1);
      g_hash_table_insert (operation->events, key, event);
    }

  if (g_str_equal (signal, "OperationUpdated"))
    {
      g_variant_get_child (parameters, 2, "t", &event->token);
      g_clear_pointer (&event->view, g_variant_unref);
      event->view = g_variant_get_child_value (parameters, 3);
    }
  else if (!event->ended)
    {
      g_autoptr(GVariant) results = g_variant_get_child_value (parameters, 3);
      guint response;

      g_variant_get_child (parameters, 2, "u", &response);
      event->ended = g_variant_ref_sink (g_variant_new ("(u@a{sv})", response,
                                                      g_steal_pointer (&results)));
    }

  if (!dex_future_is_resolved (DEX_FUTURE (operation->updated)))
    dex_promise_resolve_boolean (operation->updated, TRUE);
}

CertificateHandler *
certificate_handler_new (GDBusConnection         *connection,
                         XdpDbusImplCertificate1 *impl)
{
  CertificateHandler *handler = g_object_new (CERTIFICATE_TYPE_HANDLER, NULL);

  handler->connection = g_object_ref (connection);
  handler->impl = g_object_ref (impl);
  handler->owner_subscription = g_dbus_connection_signal_subscribe (
    connection, "org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged",
    "/org/freedesktop/DBus", CERTIFICATE_HANDLER_NAME, G_DBUS_SIGNAL_FLAGS_NONE,
    on_name_owner_changed, handler, NULL);
  handler->signal_subscription = g_dbus_connection_signal_subscribe (
    connection, NULL, CERTIFICATE_HANDLER_IFACE, NULL, DESKTOP_DBUS_PATH, NULL,
    G_DBUS_SIGNAL_FLAGS_NONE, on_handler_signal, handler, NULL);

  return handler;
}

uint64_t
certificate_handler_get_generation (CertificateHandler *handler)
{
  return handler->generation;
}

XdpDbusHandlerCertificate1 *
certificate_handler_ref_proxy (CertificateHandler  *handler,
                               GError             **error)
{
  g_autoptr(GVariant) started = NULL;
  g_autoptr(GVariant) reply = NULL;
  g_autoptr(XdpDbusHandlerCertificate1) proxy = NULL;
  g_autofree char *owner = NULL;
  uint64_t generation = handler->generation;

  if (handler->proxy)
    return g_object_ref (handler->proxy);

  /* dbus-daemon answers ServiceUnknown for an owned name with no .service
   * file, so GetNameOwner decides whether there is an owner. */
  started = dex_await_variant (dex_dbus_connection_call (
    handler->connection, "org.freedesktop.DBus", "/org/freedesktop/DBus",
    "org.freedesktop.DBus", "StartServiceByName",
    g_variant_new ("(su)", CERTIFICATE_HANDLER_NAME, 0), G_VARIANT_TYPE ("(u)"),
    G_DBUS_CALL_FLAGS_NONE, -1), NULL);

  reply = dex_await_variant (dex_dbus_connection_call (
    handler->connection, "org.freedesktop.DBus", "/org/freedesktop/DBus",
    "org.freedesktop.DBus", "GetNameOwner",
    g_variant_new ("(s)", CERTIFICATE_HANDLER_NAME), G_VARIANT_TYPE ("(s)"),
    G_DBUS_CALL_FLAGS_NONE, -1), error);
  if (!reply)
    return NULL;

  g_variant_get (reply, "(s)", &owner);
  /* A name transition during activation must not install an obsolete owner. */
  if (generation != handler->generation ||
      (handler->observed_owner && !g_str_equal (owner, handler->observed_owner)))
    goto gone;

  if (handler->owner && !g_str_equal (owner, handler->owner))
    goto gone;
  if (!handler->owner)
    handler->owner = g_strdup (owner);

  proxy = dex_await_object (xdp_dbus_handler_certificate1_proxy_new_future (
    handler->connection,
    G_DBUS_PROXY_FLAGS_DO_NOT_LOAD_PROPERTIES | G_DBUS_PROXY_FLAGS_DO_NOT_AUTO_START,
    owner, DESKTOP_DBUS_PATH), error);
  if (!proxy)
    return NULL;

  if (generation != handler->generation || g_strcmp0 (owner, handler->owner) != 0)
    goto gone;

  g_dbus_proxy_set_default_timeout (G_DBUS_PROXY (proxy), G_MAXINT);
  g_set_object (&handler->proxy, proxy);
  return g_steal_pointer (&proxy);

 gone:
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_CLOSED, "Certificate handler changed");
  return NULL;
}

static DexFuture *
handler_call (GDBusProxy         *proxy,
              const char         *method,
              GVariant           *parameters,
              const GVariantType *reply_type)
{
  return dex_dbus_connection_call (
    g_dbus_proxy_get_connection (proxy), g_dbus_proxy_get_name (proxy),
    DESKTOP_DBUS_PATH, g_dbus_proxy_get_interface_name (proxy), method, parameters,
    reply_type, G_DBUS_CALL_FLAGS_NO_AUTO_START, G_MAXINT);
}

static DexFuture *
dialog_call (Operation          *operation,
             const char         *method,
             GVariant           *parameters,
             const GVariantType *reply_type)
{
  GDBusProxy *impl = G_DBUS_PROXY (operation->handler->impl);

  return dex_dbus_connection_call (
    g_dbus_proxy_get_connection (impl), operation->impl_owner,
    DESKTOP_DBUS_PATH, g_dbus_proxy_get_interface_name (impl), method, parameters,
    reply_type, G_DBUS_CALL_FLAGS_NO_AUTO_START, G_MAXINT);
}

static void
on_impl_owner_changed (GObject    *object,
                       GParamSpec *pspec,
                       gpointer    user_data)
{
  Operation *operation = user_data;
  g_autofree char *owner = g_dbus_proxy_get_name_owner (G_DBUS_PROXY (object));

  if (g_strcmp0 (owner, operation->impl_owner) != 0 &&
      dex_future_is_pending (DEX_FUTURE (operation->impl_error)))
    dex_promise_reject (operation->impl_error,
                        g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CLOSED,
                                             "Certificate dialog implementation changed"));
}

static GVariant *
answer (guint       response,
        const char *reason)
{
  GVariantBuilder results = G_VARIANT_BUILDER_INIT (G_VARIANT_TYPE_VARDICT);

  if (reason)
    g_variant_builder_add (&results, "{sv}", "reason", g_variant_new_string (reason));
  return g_variant_ref_sink (g_variant_new ("(ua{sv})", response, &results));
}

static GVariant *
chooser_view (GVariant *view,
              GVariant *options)
{
  GVariantDict dict;
  const char *activation_token;

  g_variant_dict_init (&dict, view);
  g_variant_dict_remove (&dict, "activation_token");
  if (options && g_variant_lookup (options, "activation_token", "&s", &activation_token))
    g_variant_dict_insert (&dict, "activation_token", "s", activation_token);
  return g_variant_ref_sink (g_variant_dict_end (&dict));
}

static DexFuture *
on_update_finished (DexFuture *future,
                    gpointer   user_data)
{
  DexPromise *promise = user_data;
  g_autoptr(GError) error = NULL;

  dex_future_get_value (future, &error);
  if (error && dex_future_is_pending (DEX_FUTURE (promise)))
    dex_promise_reject (promise, g_steal_pointer (&error));
  return dex_future_new_true ();
}

static GVariant *
wait_call (Operation  *operation,
           DexFuture  *call,
           GError    **error)
{
  CertificateHandler *handler = operation->handler;

  /* A signal winning the race must not cancel the pending D-Bus call. */
  dex_future_disown (dex_ref (call));

  for (;;)
    {
      OperationEvent *event = g_hash_table_lookup (operation->events, &operation->instance);

      if (operation->generation != handler->generation ||
          xdp_request_dex_is_closed (operation->request))
        return NULL;
      if (event && event->ended)
        return NULL;
      if (dex_future_is_rejected (DEX_FUTURE (operation->impl_error)))
        return NULL;

      if (event && event->view && operation->dialog)
        {
          if (event->token == operation->token)
            {
              g_autoptr(GVariant) view = chooser_view (event->view, NULL);
              DexFuture *update;

              update = dialog_call (operation, "UpdateChooser",
                                      g_variant_new ("(o@a{sv})", operation->dialog, view),
                                      G_VARIANT_TYPE_UNIT);
              dex_future_disown (dex_future_finally (
                update, on_update_finished, dex_ref (operation->impl_error), dex_unref));
              g_clear_pointer (&event->view, g_variant_unref);
            }
        }

      if (!dex_future_is_pending (call))
        return dex_await_variant (dex_ref (call), error);

      if (dex_future_is_resolved (DEX_FUTURE (operation->updated)))
        {
          dex_clear (&operation->updated);
          operation->updated = dex_promise_new ();
        }

      {
        g_autoptr(GError) wait_error = NULL;

        /* Other rejections are handled by the checks above. */
        if (!dex_await (dex_future_first (
              dex_ref (call), xdp_request_dex_wait_closed (operation->request),
              dex_ref (handler->changed), dex_ref (operation->updated),
              dex_ref (operation->impl_error), NULL), &wait_error) &&
            g_error_matches (wait_error, DEX_ERROR, DEX_ERROR_FIBER_CANCELLED))
          {
            g_propagate_error (error, g_steal_pointer (&wait_error));
            return NULL;
          }
      }
    }
}

typedef struct
{
  XdpSessionDex *session;
  GDBusProxy *proxy;
} LateReply;

static void
late_reply_free (LateReply *late)
{
  g_object_unref (late->session);
  g_object_unref (late->proxy);
  g_free (late);
}

static DexFuture *
on_late_reply (DexFuture *future,
               gpointer   user_data)
{
  LateReply *late = user_data;
  g_autoptr(GVariant) reply = dex_await_variant (dex_ref (future), NULL);

  if (reply)
    {
      g_autoptr(GVariant) results = NULL;
      guint response;

      g_variant_get (reply, "(u@a{sv})", &response, &results);
      if (response == 0 && !xdp_variant_contains_key (results, "step"))
        {
          if (!xdp_session_dex_is_closed (late->session))
            xdp_session_dex_end (late->session);
          else
            /* The session discovery close chain may already have timed out. */
            dex_future_disown (dex_dbus_connection_call (
              g_dbus_proxy_get_connection (late->proxy),
              g_dbus_proxy_get_name (late->proxy),
              xdp_session_dex_get_object_path (late->session),
              "org.freedesktop.impl.portal.Session", "Close", NULL,
              G_VARIANT_TYPE_UNIT, G_DBUS_CALL_FLAGS_NO_AUTO_START, -1));
        }
    }
  return dex_future_new_true ();
}

static void
abandon_call (Operation *operation,
              DexFuture *call)
{
  LateReply *late = g_new0 (LateReply, 1);

  late->session = g_object_ref (operation->session);
  late->proxy = g_object_ref (G_DBUS_PROXY (operation->proxy));
  dex_future_disown (dex_future_finally (dex_ref (call), on_late_reply, late,
                                        (GDestroyNotify) late_reply_free));
}

GVariant *
certificate_handler_run (CertificateHandler *handler,
                         uint64_t            generation,
                         XdpRequestDex      *request,
                         XdpSessionDex      *session,
                         const char         *method,
                         const char         *parent_window,
                         GVariant           *options,
                         GError            **error)
{
  static uint64_t next_dialog;
  g_autoptr(XdpDbusHandlerCertificate1) proxy = NULL;
  g_autoptr(DexFuture) call = NULL;
  g_autoptr(GVariant) reply = NULL;
  Operation operation = { 0 };
  const char *handle = xdp_request_dex_get_object_path (request);
  const char *session_handle = xdp_session_dex_get_object_path (session);
  const char *app_id = xdp_app_info_get_id (xdp_session_dex_get_app_info (session));
  gboolean acquire = g_str_equal (method, "Acquire");
  gboolean create = g_str_equal (method, "CreateSession");
  gboolean cancel = FALSE;
  gboolean handler_pending = TRUE;

  if (generation != handler->generation)
    return answer (2, "backend_gone");
  proxy = certificate_handler_ref_proxy (handler, error);
  if (!proxy)
    return generation != handler->generation ? answer (2, "backend_gone") : NULL;
  if (generation != handler->generation)
    return answer (2, "backend_gone");
  if (xdp_request_dex_is_closed (request))
    return NULL;

  operation.handler = handler;
  operation.proxy = proxy;
  operation.request = request;
  operation.session = session;
  operation.generation = generation;
  operation.updated = dex_promise_new ();
  operation.impl_error = dex_promise_new ();
  operation.events = g_hash_table_new_full (g_int64_hash, g_int64_equal, g_free,
                                           (GDestroyNotify) operation_event_free);
  g_hash_table_insert (handler->operations, (gpointer) handle, &operation);

  if (create)
    call = handler_call (G_DBUS_PROXY (proxy), method,
                          g_variant_new ("(oos@a{sv}@a{sv})", handle, session_handle, app_id,
                                         empty_vardict (), empty_vardict ()),
                          G_VARIANT_TYPE ("(ua{sv})"));
  else
    call = handler_call (G_DBUS_PROXY (proxy), method,
                          g_variant_new ("(oo@a{sv})", handle, session_handle, options),
                          G_VARIANT_TYPE ("(ua{sv})"));

  for (;;)
    {
      g_autoptr(GVariant) results = NULL;
      g_autoptr(GVariant) view = NULL;
      const char *step = NULL;
      const char *reason = NULL;
      guint response;
      uint64_t instance = 0;
      uint64_t candidate_id;

      reply = wait_call (&operation, call, error);
      if (!reply)
        break;
      handler_pending = FALSE;
      g_variant_get (reply, "(u@a{sv})", &response, &results);
      g_variant_lookup (results, "reason", "&s", &reason);
      if (g_strcmp0 (reason, "stale_step") == 0)
        goto protocol_error;
      if (!xdp_variant_contains_key (results, "step"))
        break;
      if (!acquire)
        {
          g_clear_pointer (&reply, g_variant_unref);
          reply = answer (2, "unsupported");
          cancel = TRUE;
          break;
        }
      view = g_variant_lookup_value (results, "view", G_VARIANT_TYPE_VARDICT);
      if (response != 0 || !g_variant_lookup (results, "step", "&s", &step) ||
          !g_str_equal (step, "chooser") || !view ||
          !g_variant_lookup (results, "instance", "t", &instance) || !instance ||
          (operation.instance && operation.instance != instance) ||
          !g_variant_lookup (results, "token", "t", &operation.token) || !operation.token)
        goto protocol_error;
      operation.instance = instance;

      if (!operation.dialog)
        {
          operation.impl_owner = g_dbus_proxy_get_name_owner (G_DBUS_PROXY (handler->impl));
          if (!operation.impl_owner)
            {
              g_clear_pointer (&reply, g_variant_unref);
              reply = answer (2, "no_display");
              cancel = TRUE;
              break;
            }
          operation.impl_owner_changed = g_signal_connect (
            handler->impl, "notify::g-name-owner", G_CALLBACK (on_impl_owner_changed), &operation);
          operation.dialog =
            g_strdup_printf (DESKTOP_DBUS_PATH "/certificate/dialog/d%" G_GUINT64_FORMAT,
                             ++next_dialog);
        }
      {
        g_autoptr(GVariant) presented = chooser_view (view, options);

        dex_clear (&call);
        call = dialog_call (&operation, "ChooseCertificate",
                              g_variant_new ("(ooss@a{sv})", handle, operation.dialog,
                                             app_id, parent_window, presented),
                              G_VARIANT_TYPE ("(ua{sv})"));
      }
      g_clear_pointer (&reply, g_variant_unref);
      reply = wait_call (&operation, call, error);
      if (!reply)
        {
          if (error && *error)
            {
              g_clear_error (error);
              reply = answer (2, "no_display");
              cancel = TRUE;
            }
          break;
        }
      g_clear_pointer (&results, g_variant_unref);
      g_variant_get (reply, "(u@a{sv})", &response, &results);
      if (response != 0)
        {
          g_clear_pointer (&reply, g_variant_unref);
          reply = answer (response == 1 ? 1 : 2, response == 1 ? NULL : "no_display");
          cancel = TRUE;
          break;
        }
      if (!g_variant_lookup (results, "candidate_id", "t", &candidate_id))
        goto protocol_error;

      dex_clear (&call);
      call = handler_call (G_DBUS_PROXY (proxy), "Choose",
                            g_variant_new ("(ott)", handle, operation.token, candidate_id),
                            G_VARIANT_TYPE ("(ua{sv})"));
      handler_pending = TRUE;
      g_clear_pointer (&reply, g_variant_unref);
    }

  if (!reply)
    {
      OperationEvent *event = g_hash_table_lookup (operation.events, &operation.instance);

      if (handler_pending && (create || acquire))
        abandon_call (&operation, call);
      if (generation != handler->generation)
        {
          g_clear_error (error);
          reply = answer (2, "backend_gone");
          xdp_session_dex_end (session);
        }
      else if (xdp_request_dex_is_closed (request))
        cancel = TRUE;
      else if (event && event->ended)
        {
          g_clear_error (error);
          reply = g_variant_ref (event->ended);
        }
      else if (dex_future_is_rejected (DEX_FUTURE (operation.impl_error)))
        {
          g_clear_error (error);
          reply = answer (2, "no_display");
          cancel = TRUE;
        }
      else
        cancel = !create;
    }

 out:
  if (xdp_request_dex_is_closed (request))
    cancel = TRUE;
  g_hash_table_remove (handler->operations, handle);
  if (cancel)
    dex_future_disown (handler_call (G_DBUS_PROXY (proxy), "Cancel",
                                     g_variant_new ("(o)", handle), G_VARIANT_TYPE_UNIT));
  if (operation.dialog)
    dex_future_disown (dialog_call (&operation, "CloseDialog",
                                     g_variant_new ("(o)", operation.dialog), G_VARIANT_TYPE_UNIT));
  if (operation.impl_owner_changed)
    g_signal_handler_disconnect (handler->impl, operation.impl_owner_changed);
  g_free (operation.impl_owner);
  g_free (operation.dialog);
  g_hash_table_unref (operation.events);
  dex_clear (&operation.updated);
  dex_clear (&operation.impl_error);
  return g_steal_pointer (&reply);

 protocol_error:
  g_clear_pointer (&reply, g_variant_unref);
  reply = answer (2, "backend_protocol_error");
  cancel = TRUE;
  goto out;
}

GVariant *
certificate_handler_get_capabilities (CertificateHandler  *handler,
                                      const char          *app_id,
                                      GError             **error)
{
  g_autoptr(XdpDbusHandlerCertificate1) proxy = NULL;
  g_autoptr(GVariant) reply = NULL;
  uint64_t generation = handler->generation;
  g_autoptr(DexFuture) call = NULL;

  proxy = certificate_handler_ref_proxy (handler, error);
  if (!proxy)
    return NULL;
  call = handler_call (G_DBUS_PROXY (proxy), "GetCapabilities",
                        g_variant_new ("(s@a{sv})", app_id, empty_vardict ()),
                        G_VARIANT_TYPE ("(a{sv})"));
  dex_await (dex_future_first (dex_ref (call), dex_ref (handler->changed), NULL), NULL);
  if (generation != handler->generation)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_CLOSED, "Certificate handler changed");
      return NULL;
    }
  reply = dex_await_variant (g_steal_pointer (&call), error);
  return reply ? g_variant_get_child_value (reply, 0) : NULL;
}
