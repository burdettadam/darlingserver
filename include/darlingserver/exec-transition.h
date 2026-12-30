/*
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Darling Developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling. If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef DARLINGSERVER_EXEC_TRANSITION_H
#define DARLINGSERVER_EXEC_TRANSITION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>

/* Internal matched-runtime protocol. Version 6 includes owned standard plans
 * and their confirmation in selected startup. This identifies an operation; it does
 * not attest an executable or authorize a change of guest/native privilege. */
#define DSERVER_EXEC_PROTOCOL_VERSION UINT32_C(6)

/* Selected ExecCheckin success requiring confinement before Admit. Zero
 * remains ordinary success. This is sequencing, never credential authority. */
#define DSERVER_EXEC_CHECKIN_PROTECT 1
/* Direct selected checkout must match the subsequent Bind disposition.
 * This requests a protected handoff and never authorizes a transition. */
#define DSERVER_EXEC_CHECKOUT_PROTECT 1
#define DSERVER_EXEC_ENV_NAME "__mldr_exec"
#define DSERVER_EXEC_ENV_PREFIX DSERVER_EXEC_ENV_NAME "="
#define DSERVER_EXEC_TRANSITION_TEXT_SIZE 64
#define DSERVER_EXEC_IMAGE_ENV_NAME "__mldr_exec_fd"
#define DSERVER_EXEC_IMAGE_ENV_PREFIX DSERVER_EXEC_IMAGE_ENV_NAME "="
#define DSERVER_EXEC_IMAGE_TEXT_SIZE 12
/* Selected exec already supplies a guest pathname spelling. This optional
 * metadata marker prevents host-root translation; it grants no source or
 * credential authority and requires the existing transition and image. */
#define DSERVER_EXEC_GUEST_PATH_ENV_NAME "__mldr_exec_guest_path"
#define DSERVER_EXEC_GUEST_PATH_ENV_PREFIX DSERVER_EXEC_GUEST_PATH_ENV_NAME "="
#define DSERVER_EXEC_GUEST_PATH_ENV_VALUE "1"

typedef struct dserver_exec_transition {
	uint64_t process_identity;
	uint64_t attempt;
} dserver_exec_transition_t;

static inline bool dserver_exec_transition_number(const char** cursor, uint64_t* result) {
	const char* p = *cursor;
	uint64_t value = 0;
	/* All fields are nonzero and use a canonical decimal representation. */
	if (*p < '1' || *p > '9') return false;
	do {
		unsigned digit = (unsigned)(*p - '0');
		if (value > (UINT64_MAX - digit) / 10) return false;
		value = value * 10 + digit;
		++p;
	} while (*p >= '0' && *p <= '9');
	*cursor = p;
	*result = value;
	return true;
}

static inline bool dserver_exec_transition_parse(const char* text, dserver_exec_transition_t* result) {
	if (!text || !result) return false;
	uint64_t version;
	dserver_exec_transition_t parsed;
	if (!dserver_exec_transition_number(&text, &version) ||
		version != DSERVER_EXEC_PROTOCOL_VERSION || *text++ != ':' ||
		!dserver_exec_transition_number(&text, &parsed.process_identity) || *text++ != ':' ||
		!dserver_exec_transition_number(&text, &parsed.attempt) || *text != '\0') return false;
	*result = parsed;
	return true;
}

static inline size_t dserver_exec_transition_decimal(char* output, uint64_t value) {
	char reversed[20];
	size_t length = 0;
	do {
		reversed[length++] = (char)('0' + value % 10);
		value /= 10;
	} while (value);
	for (size_t i = 0; i < length; ++i) output[i] = reversed[length - i - 1];
	return length;
}

static inline bool dserver_exec_transition_format(char* output, size_t capacity,
	const dserver_exec_transition_t* transition) {
	if (!output || !transition || !transition->process_identity || !transition->attempt) return false;
	/* Three uint64 decimal fields, two separators and a terminator fit in 64
	 * bytes. Prepare privately so a short destination remains unchanged. */
	char text[DSERVER_EXEC_TRANSITION_TEXT_SIZE];
	size_t length = dserver_exec_transition_decimal(text, DSERVER_EXEC_PROTOCOL_VERSION);
	text[length++] = ':';
	length += dserver_exec_transition_decimal(text + length, transition->process_identity);
	text[length++] = ':';
	length += dserver_exec_transition_decimal(text + length, transition->attempt);
	text[length] = '\0';
	if (capacity <= length) return false;
	for (size_t i = 0; i <= length; ++i) output[i] = text[i];
	return true;
}

static inline bool dserver_exec_transition_is_env(const char* entry) {
	const char* prefix = DSERVER_EXEC_ENV_PREFIX;
	if (!entry) return false;
	while (*prefix) {
		if (*entry++ != *prefix++) return false;
	}
	return true;
}

/* An absent field is an initial launch. Duplicate or malformed fields are an
 * error, never a fallback to initial-launch behavior. Outputs change together
 * only on success. The loader removes the carrier before starting guest code. */
static inline bool dserver_exec_transition_from_env(const char* const* environment,
	dserver_exec_transition_t* transition, bool* present) {
	if (!transition || !present) return false;
	dserver_exec_transition_t parsed = {0, 0};
	bool found = false;
	if (environment) {
		for (size_t i = 0; environment[i]; ++i) {
			if (!dserver_exec_transition_is_env(environment[i])) continue;
			if (found || !dserver_exec_transition_parse(
				environment[i] + sizeof(DSERVER_EXEC_ENV_PREFIX) - 1, &parsed)) return false;
			found = true;
		}
	}
	*transition = parsed;
	*present = found;
	return true;
}

/* The descriptor number selects an inherited read-only source. Only actual
 * descriptor transfer/comparison can bind its object to the server's attempt. */
static inline bool dserver_exec_image_parse(const char* text, int* descriptor) {
	if (!text || !descriptor) return false;
	if (text[0] == '0' && text[1] == '\0') {
		*descriptor = 0;
		return true;
	}
	uint64_t parsed;
	if (!dserver_exec_transition_number(&text, &parsed) || *text != '\0' || parsed > INT_MAX) return false;
	*descriptor = (int)parsed;
	return true;
}

static inline bool dserver_exec_image_format(char* output, size_t capacity, int descriptor) {
	if (!output || descriptor < 0) return false;
	char text[DSERVER_EXEC_IMAGE_TEXT_SIZE];
	size_t length = dserver_exec_transition_decimal(text, (uint64_t)descriptor);
	if (capacity <= length) return false;
	text[length] = '\0';
	for (size_t i = 0; i <= length; ++i) output[i] = text[i];
	return true;
}

static inline bool dserver_exec_image_is_env(const char* entry) {
	const char* prefix = DSERVER_EXEC_IMAGE_ENV_PREFIX;
	if (!entry) return false;
	while (*prefix) {
		if (*entry++ != *prefix++) return false;
	}
	return true;
}

static inline bool dserver_exec_image_from_env(const char* const* environment,
	int* descriptor, bool* present) {
	if (!descriptor || !present) return false;
	int parsed = -1;
	bool found = false;
	if (environment) {
		for (size_t i = 0; environment[i]; ++i) {
			if (!dserver_exec_image_is_env(environment[i])) continue;
			if (found || !dserver_exec_image_parse(
				environment[i] + sizeof(DSERVER_EXEC_IMAGE_ENV_PREFIX) - 1, &parsed)) return false;
			found = true;
		}
	}
	*descriptor = parsed;
	*present = found;
	return true;
}

#endif
