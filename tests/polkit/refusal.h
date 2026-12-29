// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <systemd/sd-bus.h>
#include <errno.h>
#include <unistd.h>

#define AUTHORITY "org.freedesktop.PolicyKit1"
#define CHECK_AUTHORITY AUTHORITY, "/org/freedesktop/PolicyKit1/Authority", \
	AUTHORITY ".Authority", "CheckAuthorization"
enum result { DENIED, CHALLENGE, UNAVAILABLE };

// Consumes the reply and error. An affirmative answer always fails this fixture.
static inline int refusal_result(int status, sd_bus_message *reply, sd_bus_error *error) {
	if (status < 0) {
		// The isolated image deliberately omits D-Bus activation of polkitd.
		int missing = sd_bus_error_has_name(error, SD_BUS_ERROR_SERVICE_UNKNOWN);
		sd_bus_error_free(error);
		return missing ? UNAVAILABLE : status;
	}

	int allowed = 1, challenge = 0;
	int valid = sd_bus_message_has_signature(reply, "(bba{ss})") > 0 &&
		sd_bus_message_enter_container(reply, 'r', "bba{ss}") > 0 &&
		sd_bus_message_read(reply, "bb", &allowed, &challenge) > 0 &&
		sd_bus_message_skip(reply, "a{ss}") > 0 &&
		sd_bus_message_exit_container(reply) >= 0;
	sd_bus_message_unref(reply);
	if (!valid || allowed) return -EPROTO;
	return challenge ? CHALLENGE : DENIED;
}
