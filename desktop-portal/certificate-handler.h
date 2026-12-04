/* SPDX-License-Identifier: LGPL-2.1-or-later
 * SPDX-FileCopyrightText: Copyright © the xdg-desktop-portal contributors
 */

#pragma once

#include "xdp-handler-dbus-experimental.h"
#include "xdp-impl-dbus-experimental.h"
#include "xdp-request-dex.h"
#include "xdp-session-dex.h"

#define CERTIFICATE_TYPE_HANDLER (certificate_handler_get_type ())
G_DECLARE_FINAL_TYPE (CertificateHandler, certificate_handler, CERTIFICATE, HANDLER, GObject)

CertificateHandler * certificate_handler_new (GDBusConnection         *connection,
                                               XdpDbusImplCertificate1 *impl);

uint64_t certificate_handler_get_generation (CertificateHandler *handler);

XdpDbusHandlerCertificate1 * certificate_handler_ref_proxy (CertificateHandler  *handler,
                                                            GError             **error);

typedef gboolean (*CertificateHandlerCheck) (gpointer user_data);

GVariant * certificate_handler_run (CertificateHandler      *handler,
                                    uint64_t                 generation,
                                    XdpRequestDex           *request,
                                    XdpSessionDex           *session,
                                    const char              *method,
                                    const char              *parent_window,
                                    GVariant                *options,
                                    CertificateHandlerCheck  check,
                                    gpointer                 check_data,
                                    GError                 **error);

GVariant * certificate_handler_get_capabilities (CertificateHandler  *handler,
                                                 const char          *app_id,
                                                 GError             **error);
