// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated VM only. No launcher, enrollment, authentication agent or grant.
#include <systemd/sd-bus.h>
#include <errno.h>
#include <unistd.h>

#define FIXTURE "org.darlinghq.Fixture"
#define AUTHORITY "org.freedesktop.PolicyKit1"

enum result { DENIED, CHALLENGE, UNAVAILABLE };

static int check(sd_bus *bus, const char *sender, const char *action) {
	sd_bus_message *reply = NULL;
	sd_bus_error error = SD_BUS_ERROR_NULL;
	// No caller-provided details, interaction flag or retained authorization.
	int status = sd_bus_call_method(bus, AUTHORITY, "/org/freedesktop/PolicyKit1/Authority",
		AUTHORITY ".Authority", "CheckAuthorization", &error, &reply,
		"(sa{sv})sa{ss}us", "system-bus-name", 1, "name", "s", sender,
		action, 0, 0U, "");
	if (status < 0) {
		// The isolated image deliberately omits D-Bus activation of polkitd.
		int missing = sd_bus_error_has_name(&error, SD_BUS_ERROR_SERVICE_UNKNOWN);
		sd_bus_error_free(&error);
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

static int observe(sd_bus_message *message, void *data, sd_bus_error *error) {
	(void)data;
	(void)error;
	if (sd_bus_message_is_method_call(message, FIXTURE, "Observe") <= 0 ||
		sd_bus_message_has_signature(message, "") <= 0) return -EINVAL;
	const char *sender = sd_bus_message_get_sender(message);
	if (!sender || sender[0] != ':') return -EPERM;
	sd_bus_creds *creds = NULL;
	int status = sd_bus_query_sender_creds(message, SD_BUS_CREDS_EUID, &creds);
	if (status < 0) return status;
	uid_t uid = 0;
	status = sd_bus_creds_get_euid(creds, &uid);
	sd_bus_creds_unref(creds);
	if (status < 0 || uid != 1000) return -EPERM;

	sd_bus *bus = sd_bus_message_get_bus(message);
	int denied = check(bus, sender, "org.darlinghq.fixture.no");
	if (denied < 0) return denied;
	int challenge = check(bus, sender, "org.darlinghq.fixture.auth_admin");
	if (challenge < 0) return challenge;
	if (sd_bus_get_name_creds(bus, sender, 0, NULL) < 0) return -ESTALE;
	if (!((denied == DENIED && challenge == CHALLENGE) ||
		(denied == UNAVAILABLE && challenge == UNAVAILABLE))) return -EPROTO;
	return sd_bus_reply_method_return(message, "ii", denied, challenge);
}

int main(void) {
	sd_bus *bus = NULL;
	if (sd_bus_open_system(&bus) < 0) return 2;
	if (sd_bus_set_method_call_timeout(bus, 3000000) < 0) return 3;
	if (sd_bus_add_object(bus, NULL, "/org/darlinghq/Fixture", observe, NULL) < 0) return 4;
	if (sd_bus_request_name(bus, FIXTURE, 0) < 0) return 5;
	for (;;) {
		int status = sd_bus_process(bus, NULL);
		if (status < 0) return 6;
		if (!status && sd_bus_wait(bus, UINT64_MAX) < 0) return 7;
	}
}
